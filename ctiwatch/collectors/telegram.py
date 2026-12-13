"""
Step 1: Telegram collector, wired into the pipeline.

For every new message:
    1. save the RAW record first   (so a pipeline bug can never lose data)
    2. send it through the pipeline (clean -> IOCs -> classify -> save)
A failure in one message or one channel never stops the loop.
"""
import asyncio
import logging

from telethon import TelegramClient
from telethon.errors import FloodWaitError

from ctiwatch import config

log = logging.getLogger(__name__)


def message_to_record(message, channel):
    """
    Turn a Telethon message into a plain dict. Returns None if it has
    neither text nor a file. Files are only DESCRIBED (name, size);
    they are never downloaded.
    """
    text = message.text or ""
    files = []
    if getattr(message, "document", None) is not None and getattr(message, "file", None):
        files.append({
            "filename": message.file.name or f"file_{message.id}",
            "size_kb": round((message.file.size or 0) / 1024, 2),
            "mime_type": message.file.mime_type,
        })
    if not text and not files:
        return None
    return {
        "source": "telegram",
        "channel": channel,
        "message_id": message.id,
        "collected_at": message.date.isoformat() if message.date else None,
        "message_raw": text,
        "files": files,
    }


class TelegramCollector:
    def __init__(self, pipeline, storage, channels, api_id, api_hash,
                 interval=None, limit=None, session=None):
        self.pipeline = pipeline
        self.storage = storage
        self.channels = channels
        self.api_id = int(api_id)
        self.api_hash = api_hash
        self.interval = interval or config.COLLECT_INTERVAL_SECONDS
        self.limit = limit or config.FETCH_LIMIT
        self.session = session or config.SESSION_PATH
        self.state = storage.load_state()          # {channel: last message id seen}

    async def collect_channel(self, client, channel):
        min_id = self.state.get(channel, 0)
        newest = min_id
        collected = 0

        async for message in client.iter_messages(channel, limit=self.limit, min_id=min_id):
            newest = max(newest, message.id)
            record = message_to_record(message, channel)
            if record is None:
                continue
            self.storage.save_raw(record)                 # 1. raw first
            collected += 1
            try:
                self.pipeline.process(record)             # 2. then the pipeline
            except Exception:
                self.pipeline.stats["errors"] += 1
                log.exception("Pipeline failed on %s #%s", channel, message.id)

        if newest > min_id:
            self.state[channel] = newest
            self.storage.save_state(self.state)
        log.info("%s: %d new messages", channel, collected)

    async def run_forever(self):
        client = TelegramClient(self.session, self.api_id, self.api_hash)
        await client.start()           # asks for phone + code on the first run only OR Qr code
        log.info("Connected. Monitoring %d channels every %ds",
                 len(self.channels), self.interval)
        try:
            while True:
                for channel in self.channels:
                    try:
                        await self.collect_channel(client, channel)
                    except FloodWaitError as e:
                        log.warning("Telegram rate limit: sleeping %ds", e.seconds)
                        await asyncio.sleep(e.seconds + 5)
                    except Exception as e:
                        log.warning("Skipping %s: %s", channel, e)
                    await asyncio.sleep(config.DELAY_BETWEEN_CHANNELS)
                log.info("Cycle done. Stats: %s", dict(self.pipeline.stats))
                await asyncio.sleep(self.interval)
        finally:
            await client.disconnect()
