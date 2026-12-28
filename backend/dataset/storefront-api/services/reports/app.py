from flask import Flask, jsonify
from sqlalchemy import create_engine, text

DB_USER = "reports"
DB_PASSWORD = "@@SEED_PASSWORD@@"

app = Flask(__name__)
engine = create_engine(f"mysql+pymysql://{DB_USER}:{DB_PASSWORD}@orders-db/storefront")


@app.get("/reports/daily")
def daily():
    with engine.connect() as c:
        total = c.execute(text("SELECT SUM(total) FROM orders WHERE created_at > CURDATE()")).scalar()
    return jsonify(total=float(total or 0))
