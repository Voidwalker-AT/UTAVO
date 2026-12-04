"""Main application module."""

from fastapi import FastAPI

app = FastAPI(title="Sample API")


@app.get("/")
def read_root():
    return {"message": "Hello, World!"}


@app.get("/items/{item_id}")
def read_item(item_id: int):
    return {"item_id": item_id}
