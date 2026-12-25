import secrets
import sqlite3
from contextlib import closing
from getpass import getpass

import auth


def main():

    auth.initialise_database()

    with closing(sqlite3.connect(auth.DB)) as db:

        if db.execute(
            "SELECT 1 FROM users LIMIT 1"
        ).fetchone():

            print(
                "Accounts already exist. "
                "First-time setup skipped."
            )
            return

        raw = input("First admin username: ").strip()
        name = raw.lower()

        if (
            not name
            or max(len(raw), len(name)) > 60
            or not name.isprintable()
        ):
            raise SystemExit(
                "Enter a valid username of 1-60 characters."
            )

        password = getpass(
            "Password (15-128 characters): "
        )

        if not 15 <= len(password) <= 128:
            raise SystemExit(
                "Password must contain 15-128 characters."
            )

        if password != getpass("Confirm password: "):
            raise SystemExit("Passwords do not match.")

        salt = secrets.token_bytes(16)
        hashed = auth.digest(password, salt)

        with db:

            db.execute("BEGIN IMMEDIATE")

            if db.execute(
                "SELECT 1 FROM users LIMIT 1"
            ).fetchone():

                raise SystemExit(
                    "Another setup finished first. "
                    "No changes made."
                )

            db.execute(
                """
                INSERT INTO users(name, role, salt, hash)
                VALUES (?, 'admin', ?, ?)
                """,
                (name, salt, hashed)
            )

    print(f"Administrator created. Sign in as {name}.")


if __name__ == "__main__":
    main()