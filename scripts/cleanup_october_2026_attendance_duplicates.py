#!/usr/bin/env python3
"""Remove duplicate October 2026 attendance rows after reviewing a preview."""

import argparse
import datetime
import pathlib
import sqlite3
import sys
from contextlib import closing


DEFAULT_DATABASE = pathlib.Path("/home/DHRGC/DH-DB-Webappp/members.db")
START_DATE = "2026-10-01"
END_DATE = "2026-11-01"


def find_duplicate_groups(connection):
    return connection.execute(
        """
        SELECT member_id, meeting_date, COUNT(*), COUNT(DISTINCT status)
        FROM meeting_attendance
        WHERE meeting_date >= ? AND meeting_date < ?
        GROUP BY member_id, meeting_date
        HAVING COUNT(*) > 1
        ORDER BY meeting_date, member_id
        """,
        (START_DATE, END_DATE),
    ).fetchall()


def create_backup(database_path):
    timestamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    backup_path = database_path.with_name(
        f"{database_path.name}.backup-{timestamp}"
    )
    with closing(sqlite3.connect(database_path, timeout=30)) as source:
        with closing(sqlite3.connect(backup_path)) as backup:
            source.backup(backup)
    return backup_path


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Preview or remove duplicate October 2026 attendance rows. "
            "Only groups with identical statuses are automatically deduplicated."
        )
    )
    parser.add_argument(
        "--database",
        type=pathlib.Path,
        default=DEFAULT_DATABASE,
        help=f"SQLite database path (default: {DEFAULT_DATABASE})",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Create a backup and remove duplicate rows; default is preview only.",
    )
    args = parser.parse_args()

    database_path = args.database.expanduser().resolve()
    if not database_path.is_file():
        raise SystemExit(f"Database not found: {database_path}")

    with closing(
        sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
    ) as connection:
        groups = find_duplicate_groups(connection)

    if not groups:
        print("No duplicate October 2026 attendance rows found.")
        return 0

    extra_rows = sum(group[2] - 1 for group in groups)
    conflicts = [group for group in groups if group[3] > 1]
    print(
        f"Found {len(groups)} duplicate member/date group(s), "
        f"with {extra_rows} extra row(s)."
    )
    if conflicts:
        print("Conflicting status groups (member_id, date, rows, distinct statuses):")
        for group in conflicts:
            print(f"  {group}")
        print("No conflicting groups will be changed; review them manually.")

    if not args.apply:
        print("Preview only. Re-run with --apply to clean identical-status groups.")
        return 0

    if conflicts:
        raise SystemExit("Aborting without changes because status conflicts exist.")

    backup_path = create_backup(database_path)
    print(f"Backup created: {backup_path}")

    with closing(sqlite3.connect(database_path, timeout=30)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        current_groups = find_duplicate_groups(connection)
        if any(group[3] > 1 for group in current_groups):
            connection.rollback()
            raise SystemExit(
                "Aborting without changes because a conflicting group appeared "
                "during cleanup."
            )

        deleted = connection.execute(
            """
            DELETE FROM meeting_attendance
            WHERE meeting_date >= ? AND meeting_date < ?
              AND id NOT IN (
                  SELECT MIN(id)
                  FROM meeting_attendance
                  WHERE meeting_date >= ? AND meeting_date < ?
                  GROUP BY member_id, meeting_date
              )
            """,
            (START_DATE, END_DATE, START_DATE, END_DATE),
        ).rowcount
        if find_duplicate_groups(connection):
            connection.rollback()
            raise RuntimeError("Duplicate groups remain after cleanup.")
        connection.commit()

    print(f"Removed {deleted} duplicate October 2026 attendance row(s).")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except sqlite3.Error as error:
        raise SystemExit(f"SQLite error: {error}") from error
