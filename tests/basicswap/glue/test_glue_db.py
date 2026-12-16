# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import shutil
import sqlite3
import tempfile
import unittest

import basicswap.glue.db as glue_db
from basicswap.glue.db import CURRENT_GLUE_DB_VERSION
from basicswap.glue.server import GlueServer
from tests.basicswap.glue.test_handlers import FakeSwapClient

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
VALUES = {"INTEGER": 1, "BLOB": b"\x01", "TEXT": "1"}


def glueTables(con) -> list:
    return [
        row[0]
        for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
            " AND name LIKE 'glue\\_%' ESCAPE '\\' ORDER BY name"
        )
    ]


def glueSchema(sqlite_file: str) -> dict:
    # An upgrade appends the columns it adds, so the order is not compared
    con = sqlite3.connect(sqlite_file)
    try:
        schema = {}
        for table in glueTables(con):
            columns = {
                row[1]: row[2:] for row in con.execute(f"PRAGMA table_info('{table}')")
            }
            indexes = set()
            for _, index_name, unique, _, _ in con.execute(
                f"PRAGMA index_list('{table}')"
            ):
                names = tuple(
                    row[2] for row in con.execute(f"PRAGMA index_info('{index_name}')")
                )
                indexes.add((names, unique))
            schema[table] = (columns, indexes)
        return schema
    finally:
        con.close()


def freshSchema(server_class) -> dict:
    datadir = tempfile.mkdtemp(prefix="glue_db_fresh_")
    try:
        sc = FakeSwapClient(datadir)
        server_class("127.0.0.1", 0, sc).server_close()
        return glueSchema(sc.sqlite_file)
    finally:
        shutil.rmtree(datadir, ignore_errors=True)


def loadFixture(sc, name: str, versions: dict) -> list:
    con = sqlite3.connect(sc.sqlite_file)
    try:
        with open(os.path.join(FIXTURES, name)) as fp:
            con.executescript(fp.read())
        tables = glueTables(con)
        for table in tables:
            columns = con.execute(f"PRAGMA table_info('{table}')").fetchall()
            con.execute(
                f"INSERT INTO {table} ({', '.join(c[1] for c in columns)})"
                f" VALUES ({', '.join('?' * len(columns))})",
                [VALUES[c[2]] for c in columns],
            )
        con.commit()
    finally:
        con.close()
    cursor = sc.openDB()
    try:
        for key, version in versions.items():
            sc.setIntKV(key, version, cursor)
    finally:
        sc.closeDB(cursor)
    return tables


def rowTables(module) -> list:
    return [
        cls
        for cls in vars(module).values()
        if isinstance(cls, type)
        and getattr(cls, "__tablename__", "").startswith("glue_")
    ]


class TestGlueDb(unittest.TestCase):
    def setUp(self):
        self.datadir = tempfile.mkdtemp(prefix="glue_db_")
        self.sc = FakeSwapClient(self.datadir)
        self.server = None

    def tearDown(self):
        if self.server is not None:
            self.server.server_close()
        shutil.rmtree(self.datadir, ignore_errors=True)

    def assertUpgrades(self, fixture: str, version: int) -> None:
        tables = loadFixture(self.sc, fixture, {"glue_db_version": version})
        self.server = GlueServer("127.0.0.1", 0, self.sc)
        self.assertEqual(self.sc.glue_db_version, CURRENT_GLUE_DB_VERSION)
        self.assertEqual(glueSchema(self.sc.sqlite_file), freshSchema(GlueServer))
        cursor = self.sc.openDB()
        try:
            for table in tables:
                count = cursor.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                self.assertEqual(count, 1, table)
            for cls in rowTables(glue_db):
                expected = 1 if cls.__tablename__ in tables else 0
                self.assertEqual(
                    len(list(self.sc.query(cls, cursor, {}))), expected, cls
                )
        finally:
            self.sc.closeDB(cursor, commit=False)

    def test_a_v19_db_opens_with_the_current_schema_and_its_rows(self):
        self.assertUpgrades("glue_db_v19.sql", 19)


if __name__ == "__main__":
    unittest.main()
