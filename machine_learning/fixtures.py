"""Harmless wiring fixtures. Never accepted as evidence of real performance."""

from app.features import Message, extract
from research.grouping import key

from benchmark import Row

DEMOS = [
    Message("Team lunch", "Please bring the meeting notes to lunch tomorrow."),
    Message("Urgent account warning", "Verify your password at https://example.invalid/check"),
    Message("", ""),
]


def examples():
    pairs = [
        ("Lunch tomorrow", "Urgent password reset"),
        ("Meeting notes", "Verify account immediately"),
        ("Agenda for team", "Account warning"),
        ("Bring the notes", "Confirm your password"),
        ("Team lunch schedule", "Urgent account check"),
        ("Tomorrow meeting", "Verify login"),
        ("Lunch invitation", "Your password expires"),
        ("Meeting agenda", "Account alert"),
        ("Team notes", "Urgent login request"),
        ("Please bring lunch", "Verify password"),
        ("Lunch with team", "Confirm account"),
        ("Agenda tomorrow", "Login warning"),
        ("Team meeting", "Urgent verify"),
        ("Notes for lunch", "Password alert"),
        ("Bring agenda", "Account expires"),
        ("Meeting tomorrow", "Verify your login"),
        ("Lunch plans", "Urgent password warning"),
        ("Please bring notes", "Verify account access"),
        ("Team schedule", "Login alert"),
        ("Agenda and notes", "Confirm password now"),
        ("Lunch and meeting", "Your login expires"),
        ("Schedule for tomorrow", "Verify your account"),
        ("Team invitation", "Urgent account alert"),
        ("Meeting plans", "Password check"),
    ]
    parts = {"train": [], "validation": [], "test": []}
    for i, pair in enumerate(pairs):
        split = "train" if i < 16 else "validation" if i < 20 else "test"
        for y, text in enumerate(pair):
            content = extract(Message(None, text))
            parts[split].append(Row(key(text), i, content, y))
    return parts
