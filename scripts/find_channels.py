"""
Search Telegram for candidate public channels by keyword.
Run from the project root:   python scripts/find_channels.py
Check each result by hand before adding it to channels.txt.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from telethon import TelegramClient                           # noqa: E402
from telethon.tl.functions.contacts import SearchRequest      # noqa: E402

from ctiwatch import config                                   # noqa: E402

KEYWORDS = ["data breach", "ransomware", "leaks", "CVE alerts", "combolist"]


async def main():
    client = TelegramClient(config.SESSION_PATH, int(config.TELEGRAM_API_ID), config.TELEGRAM_API_HASH)
    await client.start()
    for kw in KEYWORDS:
        result = await client(SearchRequest(q=kw, limit=15))
        print(f"\n=== {kw} ===")
        for chat in result.chats:
            username = getattr(chat, "username", None)
            if username:
                print(f"{username}  |  {chat.title}  |  {getattr(chat, 'participants_count', '?')} members")
    await client.disconnect()


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
