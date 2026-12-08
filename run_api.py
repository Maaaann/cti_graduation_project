"""
Start your API:   python run_api.py
Then open:        http://127.0.0.1:8000/docs
Stop it with Ctrl+C.   (Needs API_KEY and STORAGE_BACKEND=mongo in .env)
"""
import sys

import uvicorn

from ctiwatch import config

if __name__ == "__main__":
    if not config.API_KEY:
        sys.exit("API_KEY is missing in .env. Make one with:\n"
                 '  python -c "import secrets; print(secrets.token_urlsafe(32))"\n'
                 "then add a line  API_KEY=<that text>  to .env")
    if config.STORAGE_BACKEND != "mongo":
        sys.exit("The API needs STORAGE_BACKEND=mongo in .env")
    uvicorn.run("ctiwatch.api.app:app", host=config.API_HOST, port=config.API_PORT)
