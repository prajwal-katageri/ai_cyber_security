import argparse, os, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from sqlalchemy import select
from app.core.database import Base,engine,SessionLocal
from app.core.security import hash_password
from app.models.entities import User
from app.detection.rules import seed_rules

def main():
    p=argparse.ArgumentParser(description="Cyber Threat Intelligence Platform administration")
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("create-admin");a.add_argument("--username",required=True);a.add_argument("--email",required=True);a.add_argument("--password",required=True)
    sub.add_parser("init-db")
    args=p.parse_args();Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_rules(db)
        if args.command=="create-admin":
            if db.scalar(select(User).where(User.role=="admin")): print("An administrator already exists.");return
            if db.scalar(select(User).where(User.username==args.username)): print("Username already exists.");return
            db.add(User(username=args.username,email=args.email,password_hash=hash_password(args.password),role="admin",is_active=True));db.commit();print(f"Administrator '{args.username}' created.")
        else: print("Database tables and default detection rules initialized.")
if __name__=="__main__":main()
