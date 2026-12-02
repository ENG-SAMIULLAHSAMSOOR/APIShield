import getpass

from argon2 import PasswordHasher
from backend.database import SessionLocal
from backend.models import User


def main():
    email = input("Account email: ").strip().lower()

    if (
        email.count("@") != 1
        or len(email) > 320
        or any(c.isspace() for c in email)
        or not all(email.split("@"))
    ):
        raise SystemExit("Invalid email address")

    password = getpass.getpass("Account password: ")
    confirmation = getpass.getpass("Confirm password: ")

    if password != confirmation:
        raise SystemExit("Passwords do not match")

    if not 16 <= len(password) <= 200:
        raise SystemExit(
            "Password must contain 16 to 200 characters"
        )

    with SessionLocal() as db:

        existing = db.query(User).filter_by(
            email=email
        ).first()

        if existing:
            raise SystemExit("Account already exists")

        user = User(
            email=email,
            password_hash=PasswordHasher().hash(password),
            role="user",
            is_active=True
        )

        db.add(user)
        db.commit()

        print("INDIVIDUAL ACCOUNT CREATED")
        print("STANDARD USER ROLE ASSIGNED")


if __name__ == "__main__":
    main()
