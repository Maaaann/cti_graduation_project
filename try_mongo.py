"""Check that Python can talk to MongoDB.   Run:  python try_mongo.py"""
import sys

from pymongo import MongoClient
from pymongo.errors import PyMongoError

from ctiwatch import config

# Show only the host part, so a password in the URI is never printed
where = config.MONGO_URI.split("@")[-1]

client = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=3000)
try:
    client.admin.command("ping")
except PyMongoError as e:
    print(f"Could not connect to MongoDB at {where}")
    print("Reason:", type(e).__name__)
    print("Is the MongoDB service running? (Windows: Services -> MongoDB Server)")
    sys.exit(1)

print(f"Connected to MongoDB at {where}")
print("Server version:", client.server_info()["version"])

test = client[config.MONGO_DB]["connection_test"]
inserted = test.insert_one({"hello": "world"})
print("Inserted a test document:", inserted.inserted_id)
print("Read it back:", test.find_one({"_id": inserted.inserted_id}))
test.drop()
print("Test collection removed. Everything works.")
