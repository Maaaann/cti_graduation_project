"""
Log in to Telegram by scanning a QR code (no login code needed).

Run from the project root:   python scripts/login_qr.py

On your phone:  Telegram -> Settings -> Devices -> Link Desktop Device -> scan the QR.
This creates ctiwatch_session.session in the project folder, the same file
run_collector.py uses. After that, run_collector.py logs in by itself.

Install once:   pip install "qrcode[pil]"
"""
import asyncio
import sys
from getpass import getpass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import qrcode                                            # noqa: E402
from telethon import TelegramClient                      # noqa: E402
from telethon.errors import SessionPasswordNeededError   # noqa: E402

from ctiwatch import config                              # noqa: E402

QR_IMAGE = Path("telegram_qr.png")


def show_qr(url):
    """Print the QR in the terminal; always save a PNG too in case the terminal garbles it."""
    qr = qrcode.QRCode(border=1)
    qr.add_data(url)
    qr.make()
    try:
        qr.print_ascii(invert=True)
    except UnicodeEncodeError:
        print("(Your terminal can't draw the QR. Open telegram_qr.png instead.)")
    qr.make_image().save(QR_IMAGE)


async def main():
    if not config.TELEGRAM_API_ID or not config.TELEGRAM_API_HASH:
        sys.exit("Missing TELEGRAM_API_ID / TELEGRAM_API_HASH in .env")

    client = TelegramClient(config.SESSION_PATH, int(config.TELEGRAM_API_ID), config.TELEGRAM_API_HASH)
    await client.connect()
    try:
        if await client.is_user_authorized():
            me = await client.get_me()
            print(f"Already logged in as {me.first_name}. Nothing to do.")
            return

        qr_login = await client.qr_login()
        while True:
            show_qr(qr_login.url)
            print("\nScan it now: Telegram -> Settings -> Devices -> Link Desktop Device")
            print("(The code refreshes every 30 seconds.)\n")
            try:
                await qr_login.wait(timeout=30)
                break
            except asyncio.TimeoutError:
                await qr_login.recreate()               # new QR, try again
            except SessionPasswordNeededError:          # account has two-step verification
                await client.sign_in(password=getpass("Telegram 2-step password: "))
                break

        me = await client.get_me()
        print(f"\nLogged in as {me.first_name}. Session saved: {config.SESSION_PATH}.session")
    finally:
        await client.disconnect()
        QR_IMAGE.unlink(missing_ok=True)                # never leave the QR image lying around


if __name__ == "__main__":
    asyncio.run(main())
