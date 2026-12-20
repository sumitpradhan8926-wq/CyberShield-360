from email import policy
from email.parser import Parser


def parse_email_header(raw_header: str) -> dict:
    """
    Parse raw email header and extract basic header information.
    """

    msg = Parser(policy=policy.default).parsestr(raw_header)

    return {
        "from": msg.get("From"),
        "to": msg.get("To"),
        "subject": msg.get("Subject"),
        "date": msg.get("Date"),
        "reply_to": msg.get("Reply-To"),
        "return_path": msg.get("Return-Path"),
        "message_id": msg.get("Message-ID"),
    }