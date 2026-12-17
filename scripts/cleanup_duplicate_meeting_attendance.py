#!/usr/bin/env python3
"""Find and optionally remove duplicate member attendance rows for a meeting date."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import sqlite3


DEFAULT_DATABASE = Path(__file__).resolve().parents[1] / "members.db"


def find_duplicates(connection):
    duplicate_keys = connection.execute(
        """
        SELECT member_id, meeting_date
        FROM meeting_attendance
        GROUP BY member_id, meeting_date
        HAVING COUNT(*) > 1
        ORDER BY meeting_date, member_id
        """
    ).fetchall()

    duplicates = []
    for member_id, meeting_date in duplicate_keys:
        rows = connection.execute(
            """
            SELECT id, status
            FROM meeting_attendance
            WHERE member_id = ? AND meeting_date = ?
            ORDER BY id DESC
            """,
            (member_id, meeting_date),
        ).fetchall()
        duplicates.append((member_id, meeting_date, rows))
    return duplicates


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_DATABASE,
        help=f"SQLite database path (default: {DEFAULT_DATABASE})",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Create a backup and delete duplicates; without this, only preview.",
    )
    args = parser.parse_args()

    if not args.database.is_file():
        parser.error(f"Database does not exist: {args.database}")

    connection = sqlite3.connect(args.database)
    try:
        duplicates = find_duplicates(connection)
        if not duplicates:
            print("No duplicate meeting attendance rows found.")
            return

        removal_ids = []
        for member_id, meeting_date, rows in duplicates:
            keep_id = rows[0][0]
            delete_ids = [row[0] for row in rows[1:]]
            removal_ids.extend(delete_ids)
            statuses = ", ".join(f"{row[0]}={row[1]}" for row in rows)
            print(
                f"Member {member_id}, {meeting_date}: "
                f"keeping latest row {keep_id}; duplicate rows {delete_ids}; "
                f"statuses [{statuses}]"
            )

        print(f"{len(duplicates)} duplicate group(s); {len(removal_ids)} row(s) to remove.")
        if not args.apply:
            print("Preview only. Re-run with --apply to back up the database and delete these rows.")
            return

        backup_path = args.database.with_name(
            f"{args.database.name}.backup-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
        )
        with sqlite3.connect(backup_path) as backup:
            connection.backup(backup)
        print(f"Backup created: {backup_path}")

        connection.execute("BEGIN IMMEDIATE")
        duplicates = find_duplicates(connection)
        for member_id, meeting_date, rows in duplicates:
            delete_ids = [row[0] for row in rows[1:]]
            if delete_ids:
                placeholders = ",".join("?" for _ in delete_ids)
                connection.execute(
                    f"DELETE FROM meeting_attendance WHERE id IN ({placeholders})",
                    delete_ids,
                )
        connection.commit()
        print(f"Removed {sum(len(rows) - 1 for _, _, rows in duplicates)} duplicate row(s).")
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


if __name__ == "__main__":
    main()
