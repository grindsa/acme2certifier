"""Test cases for EmailHandler class"""

import unittest
from unittest.mock import MagicMock, Mock, patch, call
import threading
import logging
import ssl
import time
import sys
import configparser
import email
from email.mime.base import MIMEBase
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

sys.path.insert(0, ".")
sys.path.insert(1, "..")

from acme2certifier.acme_srv.email_handler import (
    EmailHandler,
    MAX_EMAIL_MULTIPARTS,
    MAX_EMAIL_SIZE,
)


class TestEmailHandler(unittest.TestCase):
    """Test EmailHandler class"""

    def setUp(self):
        """Set up test fixtures"""
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger("test_a2c")
        self.email_handler = EmailHandler(debug=True, logger=self.logger)

    def _mock_mail(
        self, search_status="OK", search_ids=b"1 2", fetch_status="OK", subjects=None
    ):
        """Helper to create a mock mail object."""
        mail = MagicMock()
        mail.search.return_value = (search_status, [search_ids])
        # Prepare different subjects for each fetch
        if subjects is None:
            subjects = ["Test 1", "Test 2"]

        def fetch_side_effect(email_id, message_parts):
            idx = int(email_id.decode()) - 1
            payload = f"Body {idx+1}".encode()
            if message_parts == "(RFC822.SIZE)":
                return (
                    fetch_status,
                    [b"%s (RFC822.SIZE %d)" % (email_id, len(payload))],
                )
            return (fetch_status, [(None, payload)])

        mail.fetch.side_effect = fetch_side_effect
        return mail

    def tearDown(self):
        """Clean up after tests"""
        if hasattr(self.email_handler, "_polling_active"):
            self.email_handler.stop_polling()

    @patch("acme2certifier.acme_srv.email_handler.load_config")
    def test_001_config_load_default_section_exists(self, mock_load_config):
        """Test _config_load with DEFAULT section"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {
            "imap_server": "imap.test.com",
            "imap_port": "993",
            "imap_use_ssl": "True",
            "smtp_server": "smtp.test.com",
            "smtp_port": "587",
            "smtp_use_tls": "True",
            "username": "test@test.com",
            "password": "testpass",
            "email_address": "test@test.com",
            "polling_timer": "120",
            "connection_timeout": "45",
        }

        mock_load_config.return_value = parser
        self.email_handler._config_load()

        self.assertEqual(self.email_handler.imap_server, "imap.test.com")
        self.assertEqual(self.email_handler.imap_port, 993)
        self.assertTrue(self.email_handler.imap_use_ssl)
        self.assertEqual(self.email_handler.smtp_server, "smtp.test.com")
        self.assertEqual(self.email_handler.smtp_port, 587)
        self.assertTrue(self.email_handler.smtp_use_tls)
        self.assertEqual(self.email_handler.username, "test@test.com")
        self.assertEqual(self.email_handler.password, "testpass")
        self.assertEqual(self.email_handler.email_address, "test@test.com")
        self.assertEqual(self.email_handler.polling_timer, 120)
        self.assertEqual(self.email_handler.connection_timeout, 45)
        self.assertTrue(self.email_handler.email_ssl_verify)

    @patch("acme2certifier.acme_srv.email_handler.load_config")
    def test_002_config_load_fallback_values(self, mock_load_config):
        """Test _config_load with fallback values"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {
            "imap_server": "imap.test.com",
            "username": "test@test.com",
            "password": "testpass",
        }
        mock_load_config.return_value = parser

        self.email_handler._config_load()

        self.assertEqual(
            self.email_handler.smtp_server, "imap.test.com"
        )  # fallback to imap_server
        self.assertEqual(
            self.email_handler.email_address, "test@test.com"
        )  # fallback to username
        self.assertEqual(self.email_handler.imap_port, 993)  # default
        self.assertEqual(self.email_handler.smtp_port, 587)  # default
        self.assertEqual(self.email_handler.polling_timer, 60)  # default
        self.assertEqual(self.email_handler.connection_timeout, 30)  # default
        self.assertTrue(self.email_handler.email_ssl_verify)

    @patch("acme2certifier.acme_srv.email_handler.load_config")
    def test_003_config_load_no_default_section(self, mock_load_config):
        """Test _config_load without DEFAULT section"""
        parser = configparser.ConfigParser()
        mock_load_config.return_value = {}
        with self.assertLogs(self.logger, level="WARNING") as log:
            self.email_handler._config_load()

        self.assertIn(
            "WARNING:test_a2c:DEFAULT configuration section not found", log.output
        )

    @patch("acme2certifier.acme_srv.email_handler.load_config")
    def test_004_config_load_invalid_port_values(self, mock_load_config):
        """Test _config_load with invalid port values"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {
            "imap_port": "invalid",
            "smtp_port": "invalid",
            "polling_timer": "invalid",
            "connection_timeout": "invalid",
        }

        mock_load_config.return_value = parser
        with self.assertLogs(self.logger, level="WARNING") as log:
            self.email_handler._config_load()

        # Check warning messages
        self.assertIn(
            "WARNING:test_a2c:Failed to parse imap_port from configuration. Using default 993. Error: invalid literal for int() with base 10: 'invalid'",
            log.output,
        )
        self.assertIn(
            "WARNING:test_a2c:Failed to parse smtp_port from configuration. Using default 587. Error: invalid literal for int() with base 10: 'invalid'",
            log.output,
        )
        self.assertIn(
            "WARNING:test_a2c:Failed to parse polling_timer from configuration. Using default 60. Error: invalid literal for int() with base 10: 'invalid'",
            log.output,
        )
        self.assertIn(
            "WARNING:test_a2c:Failed to parse connection_timeout from configuration. Using default 30. Error: invalid literal for int() with base 10: 'invalid'",
            log.output,
        )

    def test_005_smtp_config_validate_valid(self):
        """Test _smtp_config_validate with valid configuration"""
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.email_address = "test@test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        result = self.email_handler._smtp_config_validate()
        self.assertTrue(result)

    def test_006_smtp_config_validate_missing_server(self):
        """Test _smtp_config_validate with missing server"""
        self.email_handler.smtp_server = None
        with self.assertLogs(self.logger, level="ERROR") as log:
            result = self.email_handler._smtp_config_validate()
        self.assertFalse(result)
        self.assertIn("ERROR:test_a2c:SMTP server not configured", log.output)

    def test_007_smtp_config_validate_missing_email(self):
        """Test _smtp_config_validate with missing email"""
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.email_address = None
        with self.assertLogs(self.logger, level="ERROR") as log:
            result = self.email_handler._smtp_config_validate()
        self.assertFalse(result)
        self.assertIn("ERROR:test_a2c:Email address not configured", log.output)

    def test_008_smtp_config_validate_missing_credentials(self):
        """Test _smtp_config_validate with missing credentials"""
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.email_address = "test@test.com"
        self.email_handler.username = None
        with self.assertLogs(self.logger, level="ERROR") as log:
            result = self.email_handler._smtp_config_validate()
        self.assertFalse(result)
        self.assertIn("ERROR:test_a2c:Username or password not configured", log.output)

    def test_009_imap_config_validate_valid(self):
        """Test _imap_config_validate with valid configuration"""
        self.email_handler.imap_server = "imap.test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        result = self.email_handler._imap_config_validate()
        self.assertTrue(result)

    def test_010_imap_config_validate_missing_server(self):
        """Test _imap_config_validate with missing server"""
        self.email_handler.imap_server = None
        with self.assertLogs(self.logger, level="ERROR") as log:
            result = self.email_handler._imap_config_validate()
        self.assertFalse(result)
        self.assertIn("ERROR:test_a2c:IMAP server not configured", log.output)

    def test_011_imap_config_validate_missing_credentials(self):
        """Test _imap_config_validate with missing credentials"""
        self.email_handler.imap_server = "imap.test.com"
        self.email_handler.username = None
        with self.assertLogs(self.logger, level="ERROR") as log:
            result = self.email_handler._imap_config_validate()
        self.assertFalse(result)
        self.assertIn("ERROR:test_a2c:Username or password not configured", log.output)

    @patch("acme2certifier.acme_srv.email_handler.smtplib.SMTP")
    def test_012_send_email_success_tls(self, mock_smtp):
        """Test successful email sending with TLS"""
        # Setup
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.smtp_port = 587
        self.email_handler.smtp_use_tls = True
        self.email_handler.email_address = "test@test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"
        self.email_handler.connection_timeout = 30

        mock_server = MagicMock()
        mock_smtp.return_value = mock_server

        with self.assertLogs(self.logger, level="INFO") as log:
            # Test
            result = self.email_handler.send(
                to_address="recipient@test.com",
                subject="Test Subject",
                message="Test Message",
            )

        # Assertions
        self.assertTrue(result)
        # Assertions
        self.assertTrue(result)
        mock_smtp.assert_called_once_with("smtp.test.com", 587, timeout=30)
        mock_server.starttls.assert_called_once()
        starttls_kwargs = mock_server.starttls.call_args.kwargs
        self.assertIsInstance(starttls_kwargs.get("context"), ssl.SSLContext)
        self.assertEqual(starttls_kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(starttls_kwargs["context"].check_hostname)
        mock_server.ehlo.assert_called()
        mock_server.login.assert_called_once_with("test@test.com", "testpass")
        mock_server.send_message.assert_called_once()
        mock_server.quit.assert_called_once()
        self.assertIn(
            "INFO:test_a2c:Email sent successfully to recipient@test.com", log.output
        )

    @patch("acme2certifier.acme_srv.email_handler.smtplib.SMTP_SSL")
    def test_013_send_email_success_ssl(self, mock_smtp_ssl):
        """Test successful email sending with SSL"""
        # Setup
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.smtp_port = 465
        self.email_handler.smtp_use_tls = False
        self.email_handler.email_address = "test@test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        mock_server = MagicMock()
        mock_smtp_ssl.return_value = mock_server

        # Test
        result = self.email_handler.send(
            to_address="recipient@test.com",
            subject="Test Subject",
            message="Test Message",
        )

        # Assertions
        self.assertTrue(result)
        mock_smtp_ssl.assert_called_once()
        ssl_kwargs = mock_smtp_ssl.call_args.kwargs
        self.assertIsInstance(ssl_kwargs.get("context"), ssl.SSLContext)
        self.assertEqual(ssl_kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ssl_kwargs["context"].check_hostname)
        mock_server.starttls.assert_not_called()
        mock_server.send_message.assert_called_once()

    @patch("acme2certifier.acme_srv.email_handler.smtplib.SMTP")
    def test_014_send_email_with_html(self, mock_smtp):
        """Test sending email with HTML content"""
        # Setup
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.email_address = "test@test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        mock_server = MagicMock()
        mock_smtp.return_value = mock_server

        # Test
        result = self.email_handler.send(
            to_address="recipient@test.com",
            subject="Test Subject",
            message="Test Message",
            html_message="<html><body>Test HTML</body></html>",
        )

        # Assertions
        self.assertTrue(result)
        mock_server.send_message.assert_called_once()

    def test_015_send_email_invalid_config(self):
        """Test send email with invalid configuration"""
        result = self.email_handler.send(
            to_address="recipient@test.com",
            subject="Test Subject",
            message="Test Message",
        )
        self.assertFalse(result)

    @patch("acme2certifier.acme_srv.email_handler.smtplib.SMTP")
    def test_016_send_email_exception(self, mock_smtp):
        """Test send email with exception"""
        # Setup
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.email_address = "test@test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        mock_smtp.side_effect = Exception("SMTP Error")

        # Test
        result = self.email_handler.send(
            to_address="recipient@test.com",
            subject="Test Subject",
            message="Test Message",
        )

        # Assertions
        self.assertFalse(result)
        with self.assertLogs(self.logger, level="ERROR") as log:
            self.logger.error("Failed to send email: %s", "SMTP Error")

    @patch("acme2certifier.acme_srv.email_handler.imaplib.IMAP4_SSL")
    def test_017_receive_emails_success(self, mock_imap):
        """Test successful email receiving"""
        # Setup
        self.email_handler.imap_server = "imap.test.com"
        self.email_handler.imap_port = 993
        self.email_handler.imap_use_ssl = True
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        mock_mail = MagicMock()
        mock_imap.return_value = mock_mail
        mock_mail.search.return_value = ("OK", [b"1 2"])

        # Mock email message
        mock_email_data = b"Subject: Test\r\nFrom: sender@test.com\r\n\r\nTest body"

        def fetch_side_effect(email_id, message_parts):
            if message_parts == "(RFC822.SIZE)":
                return (
                    "OK",
                    [b"%s (RFC822.SIZE %d)" % (email_id, len(mock_email_data))],
                )
            return ("OK", [(None, mock_email_data)])

        mock_mail.fetch.side_effect = fetch_side_effect

        # Test
        emails = self.email_handler.receive()

        # Assertions
        self.assertEqual(len(emails), 2)  # Two email IDs: 1 and 2
        mock_imap.assert_called_once()
        imap_kwargs = mock_imap.call_args.kwargs
        self.assertIsInstance(imap_kwargs.get("ssl_context"), ssl.SSLContext)
        self.assertEqual(imap_kwargs["ssl_context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(imap_kwargs["ssl_context"].check_hostname)
        mock_mail.login.assert_called_once_with("test@test.com", "testpass")
        mock_mail.select.assert_called_once_with("INBOX")
        mock_mail.search.assert_called_once_with(None, "UNSEEN")

    @patch("acme2certifier.acme_srv.email_handler.imaplib.IMAP4")
    def test_018_receive_emails_no_ssl(self, mock_imap):
        """Test email receiving without SSL"""
        # Setup
        self.email_handler.imap_server = "imap.test.com"
        self.email_handler.imap_use_ssl = False
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        mock_mail = MagicMock()
        mock_imap.return_value = mock_mail
        mock_mail.search.return_value = ("OK", [b""])

        # Test
        emails = self.email_handler.receive()

        # Assertions
        mock_imap.assert_called_once()
        self.assertNotIn("ssl_context", mock_imap.call_args.kwargs)
        self.assertEqual(len(emails), 0)

    def test_019_receive_emails_invalid_config(self):
        """Test receive emails with invalid configuration"""
        emails = self.email_handler.receive()
        self.assertEqual(len(emails), 0)

    @patch("acme2certifier.acme_srv.email_handler.imaplib.IMAP4_SSL")
    def test_020_receive_emails_exception(self, mock_imap):
        """Test receive emails with exception"""
        # Setup
        self.email_handler.imap_server = "imap.test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"

        mock_imap.side_effect = Exception("IMAP Error")

        # Test
        emails = self.email_handler.receive()

        # Assertions
        self.assertEqual(len(emails), 0)
        with self.assertLogs(self.logger, level="ERROR") as log:
            self.logger.error("Failed to receive emails: %s", "IMAP Error")

    def test_021_email_parse_simple(self):
        """Test parsing simple email"""
        # Create mock email message
        mock_msg = MagicMock()
        mock_msg.get.side_effect = lambda key, default="": {
            "Subject": "Test Subject",
            "From": "sender@test.com",
            "To": "recipient@test.com",
            "Date": "Wed, 01 Jan 2025 12:00:00 +0000",
        }.get(key, default)
        mock_msg.is_multipart.return_value = False
        mock_msg.get_payload.return_value = b"Test message body"

        # Test
        parsed = self.email_handler._email_parse(mock_msg)

        # Assertions
        self.assertEqual(parsed["subject"], "Test Subject")
        self.assertEqual(parsed["from"], "sender@test.com")
        self.assertEqual(parsed["to"], "recipient@test.com")
        self.assertEqual(parsed["body"], "Test message body")
        self.assertEqual(parsed["html_body"], "")
        self.assertEqual(len(parsed["attachments"]), 0)

    def test_022_email_parse_multipart_text_html(self):
        """Test parsing multipart email with text and HTML"""
        # Create multipart email
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "Multipart Test"
        msg["From"] = "sender@example.com"
        msg["To"] = "recipient@example.com"
        msg["Date"] = "Thu, 02 Jan 2025 10:30:00 +0000"

        # Add text part
        text_part = MIMEText("This is the plain text version", "plain")
        msg.attach(text_part)

        # Add HTML part
        html_part = MIMEText(
            "<html><body><h1>This is the HTML version</h1></body></html>", "html"
        )
        msg.attach(html_part)

        # Parse the email
        parsed = self.email_handler._email_parse(msg)

        # Assertions
        self.assertEqual(parsed["subject"], "Multipart Test")
        self.assertEqual(parsed["from"], "sender@example.com")
        self.assertEqual(parsed["to"], "recipient@example.com")
        self.assertEqual(parsed["date"], "Thu, 02 Jan 2025 10:30:00 +0000")
        self.assertEqual(parsed["body"], "This is the plain text version")
        self.assertEqual(
            parsed["html_body"],
            "<html><body><h1>This is the HTML version</h1></body></html>",
        )
        self.assertEqual(len(parsed["attachments"]), 0)

    def test_023_email_parse_with_attachment(self):
        """Test parsing email with attachment"""
        # Create multipart email with attachment
        msg = MIMEMultipart()
        msg["Subject"] = "Email with Attachment"
        msg["From"] = "sender@example.com"
        msg["To"] = "recipient@example.com"

        # Add text part
        text_part = MIMEText("Email with attachment", "plain")
        msg.attach(text_part)

        # Add attachment
        attachment = MIMEBase("application", "octet-stream")
        attachment.set_payload(b"This is attachment content")
        attachment.add_header("Content-Disposition", 'attachment; filename="test.txt"')
        msg.attach(attachment)

        # Parse the email
        parsed = self.email_handler._email_parse(msg)

        # Assertions
        self.assertEqual(parsed["subject"], "Email with Attachment")
        self.assertEqual(parsed["body"], "Email with attachment")
        self.assertEqual(len(parsed["attachments"]), 1)
        self.assertEqual(parsed["attachments"][0]["filename"], "test.txt")
        self.assertEqual(
            parsed["attachments"][0]["content_type"], "application/octet-stream"
        )
        self.assertEqual(
            parsed["attachments"][0]["content"], b"This is attachment content"
        )

    def test_024_start_polling(self):
        """Test starting email polling"""
        callback = MagicMock()

        with patch.object(self.email_handler, "_polling_loop") as mock_loop:
            with self.assertLogs(self.logger, level="INFO") as log:
                self.email_handler.start_polling(callback)

            self.assertTrue(self.email_handler._polling_active)
            self.assertEqual(self.email_handler._email_callback, callback)
            self.assertIsNotNone(self.email_handler._polling_thread)
            self.assertIn(
                "INFO:test_a2c:Email polling started with 60 second interval",
                log.output,
            )

    def test_025_start_polling_already_active(self):
        """Test starting polling when already active"""
        self.email_handler._polling_active = True
        callback = MagicMock()

        with self.assertLogs(self.logger, level="WARNING") as log:
            self.email_handler.start_polling(callback)
        self.assertIn("WARNING:test_a2c:Email polling is already active", log.output)

    def test_026_stop_polling(self):
        """Test stopping email polling"""
        # Setup active polling
        self.email_handler._polling_active = True
        mock_thread = MagicMock()
        self.email_handler._polling_thread = mock_thread

        with self.assertLogs(self.logger, level="INFO") as log:
            self.email_handler.stop_polling()

        self.assertFalse(self.email_handler._polling_active)
        mock_thread.join.assert_called_once_with(timeout=5)
        self.assertIn("INFO:test_a2c:Email polling stopped", log.output)

    def test_027_stop_polling_not_active(self):
        """Test stopping polling when not active"""
        self.email_handler._polling_active = False

        self.email_handler.stop_polling()

        # Should not log anything since polling wasn't active

    @patch("acme2certifier.acme_srv.email_handler.time.sleep")
    def test_028_polling_loop(self, mock_sleep):
        """Test polling loop functionality"""
        # Setup
        self.email_handler._polling_active = True
        self.email_handler.polling_timer = 2
        callback = MagicMock()
        self.email_handler._email_callback = callback

        # Mock receive method
        with patch.object(self.email_handler, "receive") as mock_receive:
            mock_receive.return_value = [{"subject": "test"}]

            # Start polling loop in thread
            thread = threading.Thread(
                target=self.email_handler._polling_loop, args=("INBOX", True)
            )
            thread.start()

            # Let it run briefly then stop
            time.sleep(0.1)
            self.email_handler._polling_active = False
            thread.join(timeout=1)

            # Verify receive was called
            mock_receive.assert_called()

    @patch("acme2certifier.acme_srv.email_handler.EmailHandler.receive")
    @patch("time.sleep")
    def test_029_polling_loop(self, mock_sleep, mock_receive):
        """Test polling loop functionality"""
        mock_sleep.return_value = MagicMock()
        self.email_handler._polling_active = True
        self.email_handler.polling_timer = 2
        callback = MagicMock()
        self.email_handler._email_callback = callback

        mock_receive.side_effect = Exception("Receive error")

        with self.assertLogs(self.logger, level="ERROR") as log:
            # Start polling loop in thread
            thread = threading.Thread(
                target=self.email_handler._polling_loop, args=("INBOX", True)
            )
            thread.start()
            time.sleep(0.01)
            self.email_handler._polling_active = False
            thread.join(timeout=1)
        self.assertIn(
            "ERROR:test_a2c:Error during email polling: Receive error", log.output
        )

    def test_030_context_manager(self):
        """Test context manager functionality"""
        with patch.object(self.email_handler, "_config_load") as mock_config:
            with patch.object(self.email_handler, "stop_polling") as mock_stop:
                with self.email_handler as handler:
                    self.assertEqual(handler, self.email_handler)
                    mock_config.assert_called_once()
                mock_stop.assert_called_once()

    @patch("acme2certifier.acme_srv.email_handler.imaplib.IMAP4_SSL")
    def test_031_receive_with_callback(self, mock_imap):
        """Test receive method with callback function"""
        # Setup
        self.email_handler.imap_server = "imap.test.com"
        self.email_handler.imap_port = 993
        self.email_handler.imap_use_ssl = True
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"
        self.email_handler.connection_timeout = 30

        # Mock IMAP connection
        mock_mail = MagicMock()
        mock_imap.return_value = mock_mail
        mock_mail.search.return_value = ("OK", [b"1 2 3"])  # Three email IDs

        # Create mock email messages
        email1_data = b"Subject: Test Email 1\r\nFrom: sender1@test.com\r\nTo: recipient@test.com\r\n\r\nFirst email body"
        email2_data = b"Subject: Test Email 2\r\nFrom: sender2@test.com\r\nTo: recipient@test.com\r\n\r\nSecond email body"
        email3_data = b"Subject: Test Email 3\r\nFrom: sender3@test.com\r\nTo: recipient@test.com\r\n\r\nThird email body"

        raw = {b"1": email1_data, b"2": email2_data, b"3": email3_data}

        def fetch_side_effect(email_id, message_parts):
            payload = raw[email_id]
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"%s (RFC822.SIZE %d)" % (email_id, len(payload))])
            return ("OK", [(None, payload)])

        mock_mail.fetch.side_effect = fetch_side_effect

        # Create callback function to track calls
        callback_calls = []

        def callback_filter(email_data):
            result = None
            if email_data["subject"] == "Test Email 2":
                result = email_data
            else:
                callback_calls.append(email_data)
            return result

        with self.assertLogs(self.logger, level="DEBUG") as log:
            # Test receive with callback
            emails = self.email_handler.receive(callback=callback_filter)

        # Assertions
        self.assertEqual("Test Email 2", emails["subject"])

        # Verify IMAP operations
        mock_mail.login.assert_called_once_with("test@test.com", "testpass")
        mock_mail.select.assert_called_once_with("INBOX")
        mock_mail.search.assert_called_once_with(None, "UNSEEN")
        self.assertEqual(
            mock_mail.fetch.call_args_list,
            [
                call(b"1", "(RFC822.SIZE)"),
                call(b"1", "(BODY.PEEK[])"),
                call(b"2", "(RFC822.SIZE)"),
                call(b"2", "(BODY.PEEK[])"),
            ],
        )

        # Verify callback was called for each email
        self.assertEqual(callback_calls[0]["subject"], "Test Email 1")
        self.assertEqual(callback_calls[0]["from"], "sender1@test.com")

        # Verify emails marked as read (default behavior)
        # expected_store_calls = [
        #    call(b"1", "+FLAGS", "\\Seen"),
        #    call(b"2", "+FLAGS", "\\Seen"),
        #    call(b"3", "+FLAGS", "\\Seen"),
        # ]
        # mock_mail.store.assert_has_calls(expected_store_calls)

        # Verify connection cleanup
        mock_mail.close.assert_called_once()
        mock_mail.logout.assert_called_once()

        self.assertIn(
            "DEBUG:test_a2c:EmailHandler.receive(): email did not pass filter",
            log.output,
        )
        self.assertIn("INFO:test_a2c:Email passed filter", log.output)
        self.assertFalse([line for line in log.output if "Test Email" in line])
        # self.assertIn('DEBUG:test_a2c:mailHandler.receive(): email did not pass filter: Test Email 3', log.output)

    def test_032_emails_fetch_no_emails(self):
        mail = self._mock_mail(search_ids=b"")
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True
        )
        self.assertEqual(emails, [])

    def test_033_emails_fetch_multiple_emails(self):
        mail = self._mock_mail()
        # Patch _email_parse to return a simple dict
        self.email_handler._email_parse = lambda msg: {
            "subject": "Test",
            "body": "Body",
        }
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True
        )
        self.assertEqual(len(emails), 2)
        mail.store.assert_any_call(b"1", "+FLAGS", "\\Seen")
        mail.store.assert_any_call(b"2", "+FLAGS", "\\Seen")

    def test_034_emails_fetch_mark_as_unread(self):
        mail = self._mock_mail()
        self.email_handler._email_parse = lambda msg: {
            "subject": "Test",
            "body": "Body",
        }
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=False
        )
        mail.store.assert_any_call(b"1", "-FLAGS", "\\Seen")
        mail.store.assert_any_call(b"2", "-FLAGS", "\\Seen")

    def test_035_emails_fetch_with_callback_returns_result(self):
        mail = self._mock_mail()

        # Only return a result for the first email
        def callback(email):
            return email if email["subject"] == "Test" else None

        self.email_handler._email_parse = lambda msg: {
            "subject": "Test",
            "body": "Body",
        }
        emails = self.email_handler._emails_fetch(
            mail, callback=callback, mark_as_read=True
        )
        self.assertEqual(emails, {"subject": "Test", "body": "Body"})

    def test_036_emails_fetch_with_callback_filters_all(self):
        mail = self._mock_mail(subjects=["NoMatch", "NoMatch2"])

        def callback(email):
            return None  # Filter out all emails

        self.email_handler._email_parse = lambda msg: {
            "subject": msg.get("Subject"),
            "body": "Body",
        }
        emails = self.email_handler._emails_fetch(
            mail, callback=callback, mark_as_read=True
        )
        self.assertEqual(emails, [])

    def test_037_emails_fetch_search_not_ok(self):
        mail = self._mock_mail(search_status="NO")
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True
        )
        self.assertEqual(emails, [])

    def test_038_emails_fetch_fetch_not_ok(self):
        mail = self._mock_mail(fetch_status="NO")
        self.email_handler._email_parse = lambda msg: {
            "subject": "Test",
            "body": "Body",
        }
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True
        )
        self.assertEqual(emails, [])

    @patch.object(EmailHandler, "send")
    def test_039_send_email_challenge_basic_functionality(self, mock_send):
        """Test send_email_challenge basic functionality"""
        # Setup
        to_address = "test@example.com"
        token1 = "abc123token"

        # Test
        with self.assertLogs(self.logger, level="DEBUG") as log:
            self.email_handler.send_email_challenge(
                to_address=to_address, token1=token1
            )

        # Verify send was called with correct parameters
        mock_send.assert_called_once()
        call_args = mock_send.call_args

        # Check arguments passed to send()
        self.assertEqual(call_args[1]["to_address"], to_address)
        self.assertEqual(call_args[1]["subject"], f"ACME: {token1}")

        # Check message content
        message = call_args[1]["message"]
        self.assertIn(to_address, message)
        self.assertIn("ACME challenge", message)
        self.assertIn("S/MIME certificate", message)
        self.assertIn("security precautions", message)
        self.assertIn("email client", message)
        self.assertIn("verification tool", message)

        # Verify debug logging
        self.assertTrue(
            any("Challenge._email_send" in message for message in log.output)
        )
        self.assertTrue(any(to_address in message for message in log.output))

    @patch.object(EmailHandler, "send")
    def test_040_send_email_challenge_with_none_parameters(self, mock_send):
        """Test send_email_challenge with None parameters"""
        # Test with None to_address
        self.email_handler.send_email_challenge(to_address=None, token1="token123")

        call_args = mock_send.call_args
        self.assertEqual(call_args[1]["to_address"], None)
        self.assertEqual(call_args[1]["subject"], "ACME: token123")

        # Reset mock
        mock_send.reset_mock()

        # Test with None token1
        self.email_handler.send_email_challenge(
            to_address="test@example.com", token1=None
        )

        call_args = mock_send.call_args
        self.assertEqual(call_args[1]["to_address"], "test@example.com")
        self.assertEqual(call_args[1]["subject"], "ACME: None")

        # Reset mock
        mock_send.reset_mock()

        # Test with both None
        self.email_handler.send_email_challenge(to_address=None, token1=None)

        call_args = mock_send.call_args
        self.assertEqual(call_args[1]["to_address"], None)
        self.assertEqual(call_args[1]["subject"], "ACME: None")

    @patch.object(EmailHandler, "send")
    def test_041_send_email_challenge_message_content(self, mock_send):
        """Test send_email_challenge message content formatting"""
        to_address = "user@domain.com"
        token1 = "xyz789token"

        self.email_handler.send_email_challenge(to_address=to_address, token1=token1)

        call_args = mock_send.call_args
        message = call_args[1]["message"]

        # Check specific message content (accounting for line breaks)
        expected_parts = [
            "automatically generated ACME challenge",
            f'"{to_address}"',
            "S/MIME certificate",
            "disregard this message",
            "security precautions",
            "email client may be able to process",
            "challenge automatically",
            "manually",
            "copy the first token",
            "designated verification tool",
            "or application",
        ]

        for part in expected_parts:
            self.assertIn(part, message)

    @patch.object(EmailHandler, "send")
    def test_042_send_email_challenge_subject_formatting(self, mock_send):
        """Test send_email_challenge subject formatting"""
        test_cases = [
            ("simple_token", "ACME: simple_token"),
            ("", "ACME: "),
            ("token-with-dashes", "ACME: token-with-dashes"),
            ("token_with_underscores", "ACME: token_with_underscores"),
            ("TokenWithMixedCase", "ACME: TokenWithMixedCase"),
            ("token.with.dots", "ACME: token.with.dots"),
        ]

        for token, expected_subject in test_cases:
            mock_send.reset_mock()
            self.email_handler.send_email_challenge(
                to_address="test@example.com", token1=token
            )

            call_args = mock_send.call_args
            self.assertEqual(call_args[1]["subject"], expected_subject)

    @patch.object(EmailHandler, "send")
    def test_043_send_email_challenge_no_default_parameters(self, mock_send):
        """Test send_email_challenge called without any parameters"""
        # This should work since both parameters have default None values
        self.email_handler.send_email_challenge()

        call_args = mock_send.call_args
        self.assertEqual(call_args[1]["to_address"], None)
        self.assertEqual(call_args[1]["subject"], "ACME: None")

        message = call_args[1]["message"]
        self.assertIn('"None"', message)  # None gets formatted into the message

    @patch.object(EmailHandler, "send", return_value="<msg-id@example.com>")
    def test_044_send_email_challenge_integration_success(self, mock_send):
        """Test send_email_challenge integration when send succeeds"""
        to_address = "success@example.com"
        token1 = "success_token"

        result = self.email_handler.send_email_challenge(
            to_address=to_address, token1=token1
        )

        self.assertEqual(result, "<msg-id@example.com>")
        mock_send.assert_called_once()

    @patch.object(EmailHandler, "send", return_value=None)
    def test_045_send_email_challenge_integration_failure(self, mock_send):
        """Test send_email_challenge integration when send fails"""
        to_address = "fail@example.com"
        token1 = "fail_token"

        result = self.email_handler.send_email_challenge(
            to_address=to_address, token1=token1
        )

        self.assertIsNone(result)
        mock_send.assert_called_once()

    @patch.object(EmailHandler, "send", side_effect=Exception("SMTP error"))
    def test_046_send_email_challenge_send_exception(self, mock_send):
        """Test send_email_challenge when send raises an exception"""
        to_address = "error@example.com"
        token1 = "error_token"

        # The exception should propagate since send_email_challenge doesn't handle it
        with self.assertRaises(Exception) as context:
            self.email_handler.send_email_challenge(
                to_address=to_address, token1=token1
            )

        self.assertEqual(str(context.exception), "SMTP error")
        mock_send.assert_called_once()

    def test_047_email_parse_headers_list_headers(self):
        """_email_parse_headers flags mailing-list List-* headers"""
        msg = MIMEText("body", "plain")
        msg["Subject"] = "List mail"
        msg["From"] = "sender@example.com"
        msg["List-Id"] = "<list.example.com>"
        parsed = self.email_handler._email_parse_headers(msg)
        self.assertTrue(parsed["has_list_headers"])

    def test_048_email_parse_attachment_without_filename(self):
        """_email_parse_attachment skips parts with no filename"""
        parsed = {"attachments": []}
        part = MIMEBase("application", "octet-stream")
        part.set_payload(b"data")
        part.add_header("Content-Disposition", "attachment")
        self.email_handler._email_parse_attachment(
            parsed, part, "application/octet-stream"
        )
        self.assertEqual(parsed["attachments"], [])

    def test_049_message_id_domain_fallbacks(self):
        """_message_id_domain uses smtp_server then localhost"""
        self.email_handler.email_address = "no-at-sign"
        self.email_handler.smtp_server = "smtp.example.com"
        self.assertEqual("smtp.example.com", self.email_handler._message_id_domain())
        self.email_handler.smtp_server = None
        self.assertEqual("localhost", self.email_handler._message_id_domain())
        self.email_handler.email_address = "user@mail.example.com"
        self.assertEqual("mail.example.com", self.email_handler._message_id_domain())

    @patch.object(EmailHandler, "_smtp_config_validate", return_value=True)
    @patch("acme2certifier.acme_srv.email_handler.smtplib.SMTP")
    def test_050_send_email_skips_login_without_credentials(
        self, mock_smtp, _mock_validate
    ):
        """send() skips SMTP login when username/password are unset"""
        self.email_handler.smtp_server = "smtp.test.com"
        self.email_handler.smtp_port = 587
        self.email_handler.smtp_use_tls = True
        self.email_handler.email_address = "test@test.com"
        self.email_handler.username = None
        self.email_handler.password = None

        mock_server = MagicMock()
        mock_smtp.return_value = mock_server

        result = self.email_handler.send(
            to_address="recipient@test.com",
            subject="Test Subject",
            message="Test Message",
        )

        self.assertTrue(result)
        mock_server.login.assert_not_called()
        mock_server.send_message.assert_called_once()
        mock_server.quit.assert_called_once()

    def test_051_ssl_context_verifies_certificates(self):
        """_ssl_context returns a verifying default SSL context"""
        self.email_handler.email_ssl_verify = True
        ctx = self.email_handler._ssl_context()
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_052_ssl_context_disabled(self):
        """_ssl_context disables verification when email_ssl_verify is False"""
        self.email_handler.email_ssl_verify = False
        ctx = self.email_handler._ssl_context()
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)

    @patch("acme2certifier.acme_srv.email_handler.load_config")
    def test_053_config_load_email_ssl_verify_false(self, mock_load_config):
        """_config_load accepts email_ssl_verify=False and logs a warning"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {
            "imap_server": "imap.test.com",
            "email_ssl_verify": "False",
        }
        mock_load_config.return_value = parser

        with self.assertLogs(self.logger, level="WARNING") as log:
            self.email_handler._config_load()

        self.assertFalse(self.email_handler.email_ssl_verify)
        self.assertTrue(
            any("email_ssl_verify=False" in entry for entry in log.output),
            log.output,
        )

    @patch("acme2certifier.acme_srv.email_handler.load_config")
    def test_054_config_load_email_ssl_verify_invalid(self, mock_load_config):
        """Invalid email_ssl_verify keeps default True"""
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {
            "imap_server": "imap.test.com",
            "email_ssl_verify": "not-a-bool",
        }
        mock_load_config.return_value = parser

        with self.assertLogs(self.logger, level="WARNING") as log:
            self.email_handler._config_load()

        self.assertTrue(self.email_handler.email_ssl_verify)
        self.assertTrue(
            any("Failed to parse email_ssl_verify" in entry for entry in log.output),
            log.output,
        )

    def test_055_emails_fetch_does_not_set_seen_implicitly(self):
        """reading an email with BODY.PEEK[] does not flag it as a side effect"""
        mail = self._mock_mail()
        self.email_handler._emails_fetch(mail, callback=None, mark_as_read=True)
        mail.fetch.assert_any_call(b"1", "(BODY.PEEK[])")
        mail.fetch.assert_any_call(b"2", "(BODY.PEEK[])")

    def test_056_emails_fetch_callback_rejected_stay_unread(self):
        """no flag is stored for emails the callback rejects"""
        mail = self._mock_mail(subjects=["NoMatch", "NoMatch2"])
        emails = self.email_handler._emails_fetch(
            mail, callback=lambda email: None, mark_as_read=True
        )
        self.assertEqual(emails, [])
        self.assertEqual(mail.fetch.call_count, 4)
        mail.store.assert_not_called()

    def test_057_emails_fetch_callback_only_accepted_marked_read(self):
        """the email the callback accepts is the only one marked as read"""
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1 2 3"])
        raw = {
            b"1": b"Subject: Other\r\nFrom: a@test.com\r\n\r\nBody 1",
            b"2": b"Subject: Mine\r\nFrom: b@test.com\r\n\r\nBody 2",
            b"3": b"Subject: Late\r\nFrom: c@test.com\r\n\r\nBody 3",
        }

        def fetch_side_effect(email_id, message_parts):
            payload = raw[email_id]
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"%s (RFC822.SIZE %d)" % (email_id, len(payload))])
            return ("OK", [(None, payload)])

        mail.fetch.side_effect = fetch_side_effect

        def callback(email):
            return email if email["subject"] == "Mine" else None

        emails = self.email_handler._emails_fetch(
            mail, callback=callback, mark_as_read=True
        )
        self.assertEqual(emails["subject"], "Mine")
        self.assertEqual(mail.fetch.call_count, 4)
        mail.store.assert_called_once_with(b"2", "+FLAGS", "\\Seen")

    def test_058_emails_fetch_subject_search(self):
        """a subject is added to the search sent to the server"""
        mail = self._mock_mail(search_ids=b"")
        self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True, subject="token1"
        )
        mail.search.assert_called_once_with(None, "UNSEEN", "SUBJECT", '"token1"')

    def test_059_emails_fetch_subject_search_quoted(self):
        """a subject with quotes and backslashes is escaped as an IMAP string"""
        mail = self._mock_mail(search_ids=b"")
        self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True, subject='a"b\\c'
        )
        mail.search.assert_called_once_with(None, "UNSEEN", "SUBJECT", '"a\\"b\\\\c"')

    def test_060_receive_passes_subject(self):
        """the subject given to receive arrives in _emails_fetch"""
        self.email_handler.imap_server = "imap.test.com"
        self.email_handler.username = "test@test.com"
        self.email_handler.password = "testpass"
        callback = MagicMock()
        with patch.object(self.email_handler, "_imap_connect") as mock_connect:
            with patch.object(self.email_handler, "_emails_fetch") as mock_fetch:
                mock_fetch.return_value = []
                self.email_handler.receive(callback=callback, subject="token1")
        mock_fetch.assert_called_once_with(
            mock_connect.return_value, callback, True, "token1"
        )

    def test_061_emails_fetch_shared_mailbox(self):
        """a poll for one challenge keeps the replies to other challenges unread"""
        raw = {
            b"1": b"Subject: Re: ACME: tokenbob\r\nFrom: bob@test.com\r\n\r\nbob",
            b"2": b"Subject: Re: ACME: tokenamy\r\nFrom: amy@test.com\r\n\r\namy",
        }
        seen = set()

        def search(_charset, *criteria):
            text = criteria[2].strip('"').encode() if len(criteria) > 2 else b""
            ids = [eid for eid in raw if eid not in seen and text in raw[eid]]
            return ("OK", [b" ".join(ids)])

        def fetch(email_id, message_parts):
            if message_parts == "(RFC822.SIZE)":
                return (
                    "OK",
                    [b"%s (RFC822.SIZE %d)" % (email_id, len(raw[email_id]))],
                )
            if "PEEK" not in message_parts:
                seen.add(email_id)
            return ("OK", [(None, raw[email_id])])

        def store(email_id, command, _flags):
            if command == "+FLAGS":
                seen.add(email_id)
            else:
                seen.discard(email_id)

        mail = MagicMock()
        mail.search.side_effect = search
        mail.fetch.side_effect = fetch
        mail.store.side_effect = store

        def reply_filter(token):
            return lambda email: email if token in email["subject"] else None

        for subject in (None, "tokeneve"):
            emails = self.email_handler._emails_fetch(
                mail, reply_filter("tokeneve"), True, subject
            )
            self.assertEqual(emails, [])
            self.assertEqual(seen, set())

        emails = self.email_handler._emails_fetch(
            mail, reply_filter("tokenamy"), True, "tokenamy"
        )
        self.assertEqual(emails["body"], "amy")
        self.assertEqual(seen, {b"2"})

        emails = self.email_handler._emails_fetch(
            mail, reply_filter("tokenbob"), True, "tokenbob"
        )
        self.assertEqual(emails["body"], "bob")
        self.assertEqual(seen, {b"1", b"2"})

    def test_062_email_parse_headers_8bit(self):
        """_email_parse_headers hands out str values for raw 8-bit headers"""
        msg = email.message_from_bytes(
            b"Subject: caf\xe9\r\nFrom: caf\xe9 <sender@example.com>\r\n"
            b"In-Reply-To: <\xe9@example.com>\r\n\r\nbody\r\n"
        )
        parsed = self.email_handler._email_parse_headers(msg)
        for field in (
            "subject",
            "from",
            "to",
            "date",
            "message_id",
            "in_reply_to",
            "references",
        ):
            self.assertIsInstance(parsed[field], str)
        self.assertEqual(parsed["subject"], "caf\ufffd")
        self.assertEqual(parsed["from"], "caf\ufffd <sender@example.com>")

    def test_063_emails_fetch_8bit_subject_does_not_abort_scan(self):
        """_emails_fetch reaches the email behind one with a raw 8-bit subject"""
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1 2"])
        raw = {
            b"1": b"Subject: caf\xe9\r\nFrom: outsider@example.com\r\n\r\nhello\r\n",
            b"2": b"Subject: ACME: token\r\nFrom: sender@example.com\r\n\r\nreply\r\n",
        }

        def fetch(email_id, message_parts):
            payload = raw[email_id]
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"%s (RFC822.SIZE %d)" % (email_id, len(payload))])
            return ("OK", [(None, payload)])

        mail.fetch.side_effect = fetch

        def callback(email_data):
            return email_data if "ACME: token" in email_data["subject"] else None

        emails = self.email_handler._emails_fetch(
            mail, callback=callback, mark_as_read=True
        )
        self.assertEqual(emails["subject"], "ACME: token")
        self.assertEqual(emails["body"], "reply\r\n")
        mail.store.assert_called_once_with(b"2", "+FLAGS", "\\Seen")

    def test_064_emails_fetch_continues_after_failing_callback(self):
        """_emails_fetch skips only the email whose callback raises"""
        mail = self._mock_mail()
        self.email_handler._email_parse = Mock(
            side_effect=[
                {"subject": "Test 1", "body": "Body"},
                {"subject": "Test 2", "body": "Body"},
            ]
        )

        def callback(email_data):
            if email_data["subject"] == "Test 1":
                raise TypeError("callback error")
            return email_data

        with self.assertLogs(self.logger, level="ERROR") as log:
            emails = self.email_handler._emails_fetch(
                mail, callback=callback, mark_as_read=True
            )
        self.assertEqual(emails["subject"], "Test 2")
        self.assertIn(
            "ERROR:test_a2c:Failed to process email b'1': callback error", log.output
        )

    def test_065_emails_fetch_continues_after_parse_error(self):
        """_emails_fetch skips only the email which fails to parse"""
        mail = self._mock_mail()
        self.email_handler._email_parse = Mock(
            side_effect=[ValueError("parse error"), {"subject": "Test", "body": "Body"}]
        )
        with self.assertLogs(self.logger, level="ERROR") as log:
            emails = self.email_handler._emails_fetch(
                mail, callback=None, mark_as_read=True
            )
        self.assertEqual(emails, [{"subject": "Test", "body": "Body"}])
        self.assertIn(
            "ERROR:test_a2c:Failed to process email b'1': parse error", log.output
        )

    def test_066_emails_fetch_skips_oversized_size(self):
        """an email over the size limit is skipped before the body is fetched"""
        small = b"Subject: Small\r\nFrom: sender@example.com\r\n\r\nBody"
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1 2"])

        def fetch(email_id, message_parts):
            if email_id == b"1" and message_parts == "(RFC822.SIZE)":
                return ("OK", [b"1 (RFC822.SIZE %d)" % (MAX_EMAIL_SIZE + 1)])
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"2 (RFC822.SIZE %d)" % len(small)])
            return ("OK", [(None, small)])

        mail.fetch.side_effect = fetch
        with self.assertLogs(self.logger, level="WARNING") as log:
            emails = self.email_handler._emails_fetch(
                mail, callback=None, mark_as_read=True
            )
        self.assertEqual([email["subject"] for email in emails], ["Small"])
        self.assertNotIn(call(b"1", "(BODY.PEEK[])"), mail.fetch.call_args_list)
        mail.store.assert_called_once_with(b"2", "+FLAGS", "\\Seen")
        self.assertIn(
            "WARNING:test_a2c:EmailHandler.receive(): skipping email: "
            f"size {MAX_EMAIL_SIZE + 1}, limit {MAX_EMAIL_SIZE}",
            log.output,
        )

    def test_067_emails_fetch_skips_oversized_body(self):
        """a fetched body over the size limit is not parsed"""
        big = b"Subject: Big\r\n\r\n" + b"A" * MAX_EMAIL_SIZE
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1"])
        mail.fetch.side_effect = [
            ("OK", [b"1 (RFC822.SIZE 10)"]),
            ("OK", [(None, big)]),
        ]
        with patch(
            "acme2certifier.acme_srv.email_handler.email.message_from_bytes"
        ) as mock_parse:
            with self.assertLogs(self.logger, level="WARNING"):
                emails = self.email_handler._emails_fetch(
                    mail, callback=None, mark_as_read=True
                )
        self.assertEqual(emails, [])
        mock_parse.assert_not_called()
        mail.store.assert_not_called()

    def test_068_emails_fetch_skips_nested_multiparts(self):
        """an email nesting more multiparts than the limit is not parsed"""
        nested = b"Subject: Nested\r\n"
        for level in range(MAX_EMAIL_MULTIPARTS + 1):
            nested += (
                b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n"
                % (level, level)
            )
        nested += b"Content-Type: text/plain\r\n\r\nBody"
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1"])

        def fetch(email_id, message_parts):
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"1 (RFC822.SIZE %d)" % len(nested)])
            return ("OK", [(None, nested)])

        mail.fetch.side_effect = fetch
        with patch(
            "acme2certifier.acme_srv.email_handler.email.message_from_bytes"
        ) as mock_parse:
            with self.assertLogs(self.logger, level="WARNING") as log:
                emails = self.email_handler._emails_fetch(
                    mail, callback=lambda email_data: email_data, mark_as_read=True
                )
        self.assertEqual(emails, [])
        mock_parse.assert_not_called()
        mail.store.assert_not_called()
        self.assertIn(
            "WARNING:test_a2c:EmailHandler.receive(): skipping email: "
            f"{MAX_EMAIL_MULTIPARTS + 1} multiparts, limit {MAX_EMAIL_MULTIPARTS}",
            log.output,
        )

    def test_069_emails_fetch_multipart_within_limits(self):
        """a multipart email inside both limits is fetched and parsed"""
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "ACME: token"
        msg["From"] = "sender@test.com"
        msg.attach(MIMEText("plain body", "plain"))
        msg.attach(MIMEText("<p>html body</p>", "html"))
        raw = msg.as_bytes()
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1"])

        def fetch(email_id, message_parts):
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"1 (RFC822.SIZE %d)" % len(raw)])
            return ("OK", [(None, raw)])

        mail.fetch.side_effect = fetch
        emails = self.email_handler._emails_fetch(
            mail,
            callback=lambda email_data: (
                email_data if "ACME: token" in email_data["subject"] else None
            ),
            mark_as_read=True,
        )
        self.assertEqual(emails["subject"], "ACME: token")
        self.assertEqual(emails["body"].rstrip("\r\n"), "plain body")
        self.assertIn("html body", emails["html_body"])

    def test_070_emails_fetch_unknown_size_still_fetches(self):
        """an email whose size is unknown is still fetched and capped by body length"""
        raw = b"Subject: Small\r\nFrom: sender@example.com\r\n\r\nBody"
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1"])
        mail.fetch.side_effect = [
            ("OK", [None]),
            ("OK", [(None, raw)]),
        ]
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True
        )
        self.assertEqual(emails[0]["subject"], "Small")
        self.assertEqual(
            mail.fetch.call_args_list,
            [call(b"1", "(RFC822.SIZE)"), call(b"1", "(BODY.PEEK[])")],
        )

    def test_071_emails_fetch_flag_update_before_mail(self):
        """a flag update in front of BODY.PEEK[] is not treated as the mail"""
        raw = b"Subject: Re: ACME: tokenamy\r\nFrom: amy@test.com\r\n\r\namy-reply"
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1"])

        def fetch(email_id, message_parts):
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"1 (RFC822.SIZE %d)" % len(raw)])
            return (
                "OK",
                [
                    b"2 (FLAGS (\\Seen))",
                    (b"1 (BODY[] {%d}" % len(raw), raw),
                    b")",
                ],
            )

        mail.fetch.side_effect = fetch
        emails = self.email_handler._emails_fetch(
            mail,
            callback=lambda email_data: (
                email_data if "tokenamy" in email_data["subject"] else None
            ),
            mark_as_read=True,
        )
        self.assertEqual("amy-reply", emails["body"].rstrip("\r\n"))

    def test_072_emails_fetch_flag_update_after_mail(self):
        """a flag update after the requested mail still yields that mail"""
        raw = b"Subject: Re: ACME: tokenamy\r\nFrom: amy@test.com\r\n\r\namy-reply"
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1"])

        def fetch(email_id, message_parts):
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"1 (RFC822.SIZE %d)" % len(raw)])
            return (
                "OK",
                [
                    (b"1 (BODY[] {%d}" % len(raw), raw),
                    b"2 (FLAGS (\\Seen))",
                    b")",
                ],
            )

        mail.fetch.side_effect = fetch
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True
        )
        self.assertEqual("amy-reply", emails[0]["body"].rstrip("\r\n"))

    def test_073_emails_fetch_skips_when_requested_literal_missing(self):
        """a FETCH answer without the requested literal skips that mail"""
        mail = MagicMock()
        mail.search.return_value = ("OK", [b"1"])

        def fetch(email_id, message_parts):
            if message_parts == "(RFC822.SIZE)":
                return ("OK", [b"1 (RFC822.SIZE 12)"])
            return ("OK", [b"2 (FLAGS (\\Seen))", b")"])

        mail.fetch.side_effect = fetch
        emails = self.email_handler._emails_fetch(
            mail, callback=None, mark_as_read=True
        )
        self.assertEqual([], emails)
        mail.store.assert_not_called()

    def test_074_email_body_get_picks_requested_id(self):
        """the helper returns the literal whose header starts with the requested id"""
        body = b"Subject: Mine\r\n\r\nbody"
        other = b"Subject: Other\r\n\r\nother"
        msg_data = [
            b"2 (FLAGS (\\Seen))",
            (b"1 (BODY[] {%d}" % len(other), other),
            (b"3 (BODY[] {%d}" % len(body), body),
            b")",
        ]
        self.assertEqual(body, EmailHandler._email_body_get(msg_data, b"3"))
        self.assertIsNone(EmailHandler._email_body_get(msg_data, b"9"))
        self.assertIsNone(EmailHandler._email_body_get([], b"1"))

    def test_075_email_body_get_keeps_none_header_mock(self):
        """legacy unit-test mocks that use a None header still return the payload"""
        payload = b"Subject: Test\r\n\r\nBody"
        self.assertEqual(payload, EmailHandler._email_body_get([(None, payload)], b"1"))

    def test_076_email_size_get_reads_tuple_chunks(self):
        """RFC822.SIZE is taken from tuple FETCH chunks as well as bare bytes."""
        mail = MagicMock()
        mail.fetch.return_value = (
            "OK",
            [(b"1 (RFC822.SIZE 42)", b"")],
        )
        self.assertEqual(42, self.email_handler._email_size_get(mail, b"1"))

    def test_077_email_body_allowed_rejects_non_bytes(self):
        """A fetched body that is not bytes is skipped before MIME parsing."""
        with self.assertLogs("test_a2c", level="WARNING") as lcm:
            self.assertFalse(self.email_handler._email_body_allowed("not-bytes"))
        self.assertIn(
            "WARNING:test_a2c:EmailHandler.receive(): skipping email: body is not bytes",
            lcm.output,
        )

    def test_078_email_body_get_accepts_str_and_int_ids(self):
        """The requested id may arrive as str or int, and FETCH headers as str."""
        body = b"Subject: Mine\r\n\r\nbody"
        self.assertEqual(
            body, EmailHandler._email_body_get([("3 (BODY[] {4})", body)], "3")
        )
        self.assertEqual(
            body, EmailHandler._email_body_get([(b"3 (BODY[] {4})", body)], 3)
        )


if __name__ == "__main__":
    unittest.main()
