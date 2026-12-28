"""email handler for ACME server"""

import re
import time
import email
import ssl
import smtplib
import imaplib
import threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import make_msgid
from typing import Dict, List, Callable, Optional, Any
from acme2certifier.acme_srv.helper import load_config

# Bound inbound mail before MIME parsing. A challenge reply is a short digest;
# parse cost grows with size times open multipart boundaries.
MAX_EMAIL_SIZE = 64 * 1024
MAX_EMAIL_MULTIPARTS = 10
_RFC822_SIZE_RE = re.compile(rb"RFC822\.SIZE (\d+)")


class EmailHandler:
    """Email handler class for sending and receiving emails"""

    def __init__(self, debug: bool = False, logger=None):
        """Initialize EmailHandler"""
        self.debug = debug
        self.logger = logger

        # IMAP configuration
        self.imap_server = None
        self.imap_port = 993
        self.imap_use_ssl = True

        # SMTP configuration
        self.smtp_server = None
        self.smtp_port = 587
        self.smtp_use_tls = True

        # TLS certificate verification for IMAP SSL / SMTP SSL / STARTTLS
        self.email_ssl_verify = True

        # Authentication
        self.username = None
        self.password = None
        self.email_address = None

        # Polling configuration
        self.polling_timer = 60  # seconds
        self.connection_timeout = 30  # seconds

        # Polling control
        self._polling_active = False
        self._polling_thread = None
        self._email_callback = None

    def __enter__(self):
        """Enter context manager"""
        self._config_load()
        return self

    def __exit__(self, *args):
        """Exit context manager"""
        self.stop_polling()

    def _config_get_int(self, config_dic, key: str, default: int) -> int:
        """Parse an integer DEFAULT setting, falling back on parse errors."""
        try:
            return int(config_dic.get("DEFAULT", key, fallback=default))
        except ValueError as err:
            self.logger.warning(
                "Failed to parse %s from configuration. Using default %s. Error: %s",
                key,
                default,
                err,
            )
            return default

    def _config_load_default(self, config_dic) -> None:
        """Load IMAP/SMTP/auth settings from the DEFAULT section."""
        self.imap_server = config_dic.get("DEFAULT", "imap_server", fallback=None)
        self.imap_port = self._config_get_int(config_dic, "imap_port", 993)
        self.imap_use_ssl = config_dic.getboolean(
            "DEFAULT", "imap_use_ssl", fallback=True
        )

        self.smtp_server = config_dic.get(
            "DEFAULT", "smtp_server", fallback=self.imap_server
        )
        self.smtp_port = self._config_get_int(config_dic, "smtp_port", 587)
        self.smtp_use_tls = config_dic.getboolean(
            "DEFAULT", "smtp_use_tls", fallback=True
        )

        try:
            self.email_ssl_verify = config_dic.getboolean(
                "DEFAULT", "email_ssl_verify", fallback=True
            )
        except ValueError as err:
            self.logger.warning(
                "Failed to parse email_ssl_verify from configuration. "
                "Using default True. Error: %s",
                err,
            )
            self.email_ssl_verify = True

        if self.email_ssl_verify is False:
            self.logger.warning(
                "TLS certificate verification is disabled "
                "(email_ssl_verify=False). IMAP/SMTP traffic is vulnerable "
                "to MITM. Prefer system trust."
            )

        self.username = config_dic.get("DEFAULT", "username", fallback=None)
        if not self.username:
            self.logger.debug("Falling back to 'user' for username")
            self.username = config_dic.get("DEFAULT", "user", fallback=None)
        self.password = config_dic.get("DEFAULT", "password", fallback=None)
        self.email_address = config_dic.get(
            "DEFAULT", "email_address", fallback=self.username
        )

        self.polling_timer = self._config_get_int(config_dic, "polling_timer", 60)
        self.connection_timeout = self._config_get_int(
            config_dic, "connection_timeout", 30
        )

    def _config_load(self):
        """Load configuration from config file"""
        self.logger.debug("EmailHandler._config_load()")

        config_dic = load_config(self.logger, "acme_srv.cfg")
        if "DEFAULT" in config_dic:
            self._config_load_default(config_dic)
        else:
            self.logger.warning("DEFAULT configuration section not found")

        self.logger.debug("EmailHandler._config_load() ended")

    def send_email_challenge(
        self, to_address: str = None, token1: str = None
    ) -> Optional[str]:
        """send challenge email and return the outbound Message-ID on success."""
        self.logger.debug("Challenge._email_send(%s)", to_address)
        message_text = f"""
This is an automatically generated ACME challenge for the email address
"{to_address}". If you did not request an S/MIME certificate for this
address, please disregard this message and consider taking appropriate
security precautions.

If you did initiate the request, your email client may be able to process
this challenge automatically. Alternatively, you may need to manually
copy the first token and paste it into the designated verification tool
or application."""

        return self.send(
            to_address=to_address, subject=f"ACME: {token1}", message=message_text
        )

    def send(
        self,
        to_address: str,
        subject: str,
        message: str,
        from_address: Optional[str] = None,
        html_message: Optional[str] = None,
    ) -> Optional[str]:
        """Send email via SMTP; return Message-ID on success, None on failure."""
        self.logger.debug("EmailHandler.send()")

        if not self._smtp_config_validate():
            return None

        try:
            # Create message
            msg = MIMEMultipart("alternative") if html_message else MIMEText(message)
            msg["Subject"] = subject
            msg["From"] = from_address or self.email_address
            msg["To"] = to_address
            msg["Message-ID"] = make_msgid(domain=self._message_id_domain())

            if html_message:
                # Add both plain text and HTML parts
                part1 = MIMEText(message, "plain")
                part2 = MIMEText(html_message, "html")
                msg.attach(part1)
                msg.attach(part2)

            # Connect to SMTP server (verify TLS certificates / hostname)
            server = self._smtp_connect()

            # Authenticate and send
            if self.username and self.password:
                server.login(self.username, self.password)

            server.send_message(msg)
            server.quit()

            message_id = msg.get("Message-ID")
            self.logger.info("Email sent successfully to %s", to_address)
            return message_id

        except Exception as err:
            self.logger.error("Failed to send email: %s", err)
            return None

    def receive(
        self,
        callback: Optional[Callable] = None,
        folder: str = "INBOX",
        mark_as_read: bool = True,
        subject: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Receive emails via IMAP and return as dictionary"""
        self.logger.debug("EmailHandler.receive()")

        if not self._imap_config_validate():
            return []

        try:
            mail = self._imap_connect()
            mail.login(self.username, self.password)
            mail.select(folder)

            emails = self._emails_fetch(mail, callback, mark_as_read, subject)

            mail.close()
            mail.logout()

            self.logger.debug(
                "EmailHandler.receive(): retrieved emails: %d", bool(emails)
            )
            return emails

        except Exception as err:
            self.logger.error("Failed to receive emails: %s", err)
            return []

    def _ssl_context(self) -> ssl.SSLContext:
        """Return SSL context for IMAP/SMTP; honors ``email_ssl_verify``."""
        if self.email_ssl_verify:
            return ssl.create_default_context()
        # Opt-out only when email_ssl_verify=False (lab / untrusted mail certs).
        return ssl._create_unverified_context()  # NOSONAR

    def _smtp_connect(self) -> smtplib.SMTP:
        """Open SMTP and upgrade with STARTTLS, or use implicit TLS."""
        tls_context = self._ssl_context()
        if self.smtp_use_tls:
            smtp = smtplib.SMTP(
                self.smtp_server, self.smtp_port, timeout=self.connection_timeout
            )
            smtp.starttls(context=tls_context)
            smtp.ehlo()
            return smtp
        return smtplib.SMTP_SSL(
            self.smtp_server,
            self.smtp_port,
            timeout=self.connection_timeout,
            context=tls_context,
        )

    def _imap_connect(self):
        """Connect to IMAP server and set timeout."""
        self.logger.debug("EmailHandler._imap_connect()")
        if self.imap_use_ssl:
            mail = imaplib.IMAP4_SSL(
                self.imap_server,
                self.imap_port,
                ssl_context=self._ssl_context(),
            )
        else:
            mail = imaplib.IMAP4(self.imap_server, self.imap_port)
        mail.socket().settimeout(self.connection_timeout)
        self.logger.debug("EmailHandler._imap_connect() ended")
        return mail

    def _email_size_get(self, mail, email_id) -> Optional[int]:
        """Return RFC822.SIZE when the server reports it, else None."""
        status, size_data = mail.fetch(email_id, "(RFC822.SIZE)")
        if status != "OK" or not size_data:
            return None
        chunks: List[bytes] = []
        for item in size_data:
            if isinstance(item, bytes):
                chunks.append(item)
            elif isinstance(item, tuple):
                chunks.extend(part for part in item if isinstance(part, bytes))
        match = _RFC822_SIZE_RE.search(b" ".join(chunks))
        return int(match.group(1)) if match else None

    def _email_body_allowed(self, email_body: bytes) -> bool:
        """True when a fetched message is small enough to parse."""
        if not isinstance(email_body, (bytes, bytearray)):
            self.logger.warning(
                "EmailHandler.receive(): skipping email: body is not bytes"
            )
            return False
        if len(email_body) > MAX_EMAIL_SIZE:
            self.logger.warning(
                "EmailHandler.receive(): skipping email: size %s, limit %s",
                len(email_body),
                MAX_EMAIL_SIZE,
            )
            return False
        multiparts = bytes(email_body).lower().count(b"multipart/")
        if multiparts > MAX_EMAIL_MULTIPARTS:
            self.logger.warning(
                "EmailHandler.receive(): skipping email: %s multiparts, limit %s",
                multiparts,
                MAX_EMAIL_MULTIPARTS,
            )
            return False
        return True

    def _emails_search_criteria(self, subject: Optional[str]) -> List[str]:
        """Build IMAP search criteria for unread mail, optionally filtered by subject."""
        criteria = ["UNSEEN"]
        if subject:
            # Mailbox is shared; skip unread mail that cannot belong to this challenge.
            quoted_subject = subject.replace("\\", "\\\\").replace('"', '\\"')
            criteria.extend(["SUBJECT", f'"{quoted_subject}"'])
        return criteria

    def _email_body_fetch(self, mail, email_id) -> Optional[bytes]:
        """Return a peek-fetched body when it is within size and multipart limits."""
        size = self._email_size_get(mail, email_id)
        if size is not None and size > MAX_EMAIL_SIZE:
            self.logger.warning(
                "EmailHandler.receive(): skipping email: size %s, limit %s",
                size,
                MAX_EMAIL_SIZE,
            )
            # Leave oversized mail unread; it may belong to another challenge.
            return None
        # RFC 3501: BODY.PEEK[] reads the message without setting \Seen.
        status, msg_data = mail.fetch(email_id, "(BODY.PEEK[])")
        if status != "OK":
            return None
        email_body = self._email_body_get(msg_data, email_id)
        if email_body is None:
            self.logger.debug(
                "EmailHandler.receive(): no content returned for email %s",
                email_id,
            )
            return None
        if not self._email_body_allowed(email_body):
            return None
        return email_body

    @staticmethod
    def _email_body_get(msg_data: Optional[List[Any]], email_id: Any) -> Optional[Any]:
        """Pick the FETCH literal that belongs to *email_id*.

        imaplib returns every untagged FETCH response collected so far. A flag
        update is a bare bytes line; the requested mail is a (header, literal)
        tuple whose header starts with that sequence number. Existing unit-test
        mocks still use ``(None, payload)`` for the only tuple.
        """
        if not msg_data:
            return None
        wanted = email_id
        if isinstance(wanted, str):
            wanted = wanted.encode()
        elif not isinstance(wanted, (bytes, bytearray)):
            wanted = str(wanted).encode()
        fallback = None
        for part in msg_data:
            if not isinstance(part, tuple) or len(part) < 2:
                continue
            header = part[0]
            if header is None:
                fallback = part[1]
                continue
            if isinstance(header, str):
                header = header.encode()
            if (
                isinstance(header, (bytes, bytearray))
                and header.split()[:1] == [wanted]
            ):
                return part[1]
        return fallback

    def _email_parse_and_filter(
        self, email_id, email_body: bytes, callback
    ) -> tuple[bool, Any]:
        """Parse one message and apply the optional callback filter."""
        try:
            email_message = email.message_from_bytes(email_body)
            parsed_email = self._email_parse(email_message)
            if not callback:
                return True, parsed_email
            result = callback(parsed_email)
        except Exception as err:
            # one broken or hostile email must not end the scan of the mailbox
            self.logger.error("Failed to process email %s: %s", email_id, err)
            return False, None

        if result:
            self.logger.info("Email passed filter")
            return True, result
        self.logger.debug("EmailHandler.receive(): email did not pass filter")
        # Leave rejected mail untouched; it may belong to another challenge.
        return False, None

    def _email_seen_flag_update(self, mail, email_id, mark_as_read: bool) -> None:
        """Set or clear the IMAP \\Seen flag for one message."""
        if mark_as_read:
            mail.store(email_id, "+FLAGS", "\\Seen")
        else:
            mail.store(email_id, "-FLAGS", "\\Seen")

    def _emails_fetch(
        self,
        mail,
        callback,
        mark_as_read: bool,
        subject: Optional[str] = None,
    ):
        """Fetch unread emails and process them."""
        self.logger.debug("EmailHandler._emails_fetch()")
        emails = []
        status, messages = mail.search(None, *self._emails_search_criteria(subject))
        if status != "OK":
            return emails

        for email_id in messages[0].split():
            email_body = self._email_body_fetch(mail, email_id)
            if email_body is None:
                continue
            accepted, value = self._email_parse_and_filter(
                email_id, email_body, callback
            )
            if not accepted:
                continue

            if callback:
                emails = value  # return this email only if callback returns a value
            else:
                emails.append(value)

            self._email_seen_flag_update(mail, email_id, mark_as_read)

            if callback:
                # The filter accepted this email.
                break
        self.logger.debug("EmailHandler._emails_fetch() ended")
        return emails

    def start_polling(
        self, callback: Callable, folder: str = "INBOX", mark_as_read: bool = True
    ):
        """Start polling for emails in a separate thread"""
        self.logger.debug("EmailHandler.start_polling()")

        if self._polling_active:
            self.logger.warning("Email polling is already active")
            return

        self._email_callback = callback
        self._polling_active = True
        self._polling_thread = threading.Thread(
            target=self._polling_loop, args=(folder, mark_as_read)
        )
        self._polling_thread.daemon = True
        self._polling_thread.start()

        self.logger.info(
            "Email polling started with %d second interval", self.polling_timer
        )

    def stop_polling(self):
        """Stop email polling"""
        self.logger.debug("EmailHandler.stop_polling()")

        if self._polling_active:
            self._polling_active = False
            if self._polling_thread:
                self._polling_thread.join(timeout=5)
            self.logger.info("Email polling stopped")

    def _polling_loop(self, folder: str, mark_as_read: bool):
        """Main polling loop (runs in separate thread)"""
        while self._polling_active:
            try:
                emails = self.receive(
                    callback=self._email_callback,
                    folder=folder,
                    mark_as_read=mark_as_read,
                )
                self.logger.debug(
                    "Polling check completed, found %d new emails", len(emails)
                )

            except Exception as err:
                self.logger.error("Error during email polling: %s", err)

            # Sleep in small increments to allow for responsive shutdown
            for _ in range(self.polling_timer):
                if not self._polling_active:
                    break
                time.sleep(1)

    def _email_parse(self, email_message) -> Dict[str, Any]:
        """Parse email message into dictionary"""
        self.logger.debug("EmailHandler._email_parse()")

        parsed = self._email_parse_headers(email_message)
        self._email_parse_body(parsed, email_message)

        self.logger.debug("EmailHandler._email_parse() ended")
        return parsed

    def _email_parse_headers(self, email_message) -> Dict[str, Any]:
        """Extract standard headers and detect mailing-list headers."""
        self.logger.debug("EmailHandler._email_parse_headers()")
        # str() is needed: raw 8-bit header values come back as email.header.Header
        parsed = {
            "subject": str(email_message.get("Subject", "")),
            "from": str(email_message.get("From", "")),
            "to": str(email_message.get("To", "")),
            "date": str(email_message.get("Date", "")),
            "message_id": str(email_message.get("Message-ID", "")),
            "in_reply_to": str(email_message.get("In-Reply-To", "")),
            "references": str(email_message.get("References", "")),
            "has_list_headers": False,
            "body": "",
            "html_body": "",
            "attachments": [],
        }
        for header_name in email_message.keys():
            if header_name.lower().startswith("list-"):
                parsed["has_list_headers"] = True
                break
        return parsed

    @staticmethod
    def _email_decode_part_payload(part) -> str:
        """Decode a message part payload as UTF-8 text."""
        return part.get_payload(decode=True).decode("utf-8", errors="ignore")

    @staticmethod
    def _email_part_is_attachment(part) -> bool:
        """True when the part is marked as an attachment."""
        return "attachment" in str(part.get("Content-Disposition", ""))

    def _email_parse_attachment(
        self, parsed: Dict[str, Any], part, content_type: str
    ) -> None:
        """Append attachment metadata to the parsed email dict."""
        self.logger.debug("EmailHandler._email_parse_attachment(%s)", content_type)
        filename = part.get_filename()
        if not filename:
            return
        parsed["attachments"].append(
            {
                "filename": filename,
                "content_type": content_type,
                "content": part.get_payload(decode=True),
            }
        )

    def _email_parse_multipart_part(self, parsed: Dict[str, Any], part) -> None:
        """Extract body, HTML, or attachment content from a multipart part."""
        self.logger.debug(
            "EmailHandler._email_parse_multipart_part(%s)",
            part.get_content_type(),
        )
        content_type = part.get_content_type()
        if self._email_part_is_attachment(part):
            self._email_parse_attachment(parsed, part, content_type)
            return

        if content_type == "text/plain":
            parsed["body"] = self._email_decode_part_payload(part)
        elif content_type == "text/html":
            parsed["html_body"] = self._email_decode_part_payload(part)

    def _email_parse_body(self, parsed: Dict[str, Any], email_message) -> None:
        """Extract plain-text, HTML, and attachment content from the message."""
        self.logger.debug("EmailHandler._email_parse_body()")
        if email_message.is_multipart():
            for part in email_message.walk():
                self._email_parse_multipart_part(parsed, part)
            return

        parsed["body"] = self._email_decode_part_payload(email_message)

    def _message_id_domain(self) -> str:
        """Derive a domain for generated Message-ID headers."""
        if self.email_address and "@" in self.email_address:
            return self.email_address.rsplit("@", 1)[1]
        if self.smtp_server:
            return self.smtp_server
        return "localhost"

    def _smtp_config_validate(self) -> bool:
        """Validate SMTP configuration"""
        if not self.smtp_server:
            self.logger.error("SMTP server not configured")
            return False
        if not self.email_address:
            self.logger.error("Email address not configured")
            return False
        if not self.username or not self.password:
            self.logger.error("Username or password not configured")
            return False
        return True

    def _imap_config_validate(self) -> bool:
        """Validate IMAP configuration"""
        if not self.imap_server:
            self.logger.error("IMAP server not configured")
            return False
        if not self.username or not self.password:
            self.logger.error("Username or password not configured")
            return False
        return True
