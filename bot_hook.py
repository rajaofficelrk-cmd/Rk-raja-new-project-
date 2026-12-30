import json
import os
from datetime import datetime, timezone
from pathlib import Path

import telebot

from analyzer import analyze_message, load_config

LOG_PATH = Path("flagged_messages.jsonl")


def build_bot(token: str) -> telebot.TeleBot:
    bot = telebot.TeleBot(token)
    cfg = load_config("config.json")

    @bot.message_handler(func=lambda m: bool(m.text))
    def handle_text(message: telebot.types.Message) -> None:
        report = analyze_message(message.text, cfg)
        if report["verdict"] == "high_risk_spam_or_scam_template":
            entry = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "chat_id": message.chat.id,
                "user_id": message.from_user.id if message.from_user else None,
                "report": report,
            }
            with LOG_PATH.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            bot.reply_to(message, f"Flagged (score={report['risk_score']}). Logged for review.")

    return bot


if __name__ == "__main__":
    token = os.environ.get("BOT_TOKEN", "").strip()
    if not token:
        raise SystemExit("Set BOT_TOKEN environment variable first.")
    build_bot(token).polling(non_stop=True)
