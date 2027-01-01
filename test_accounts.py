import sqlite3
import unittest
import accounts

class AccountTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        accounts.initialize(self.db)
    def tearDown(self):
        self.db.close()
    def test_roles(self):
        for role in ("admin","resident"):
            uid = accounts.create_account(self.db,role,role,now=100)
            row = accounts.active_account(self.db,uid,100)
            self.assertTrue(all(accounts.permits(row,a) for a in accounts.ACTIONS))
            self.assertFalse(accounts.permits(row,"unknown"))
    def test_guest(self):
        uid = accounts.create_account(self.db,"Guest","guest",expires=200,now=100)
        row = accounts.active_account(self.db,uid,100)
        self.assertTrue(accounts.permits(row,"open_pedestrian"))
        self.assertFalse(accounts.permits(row,"open_full"))
        self.assertFalse(accounts.permits(row,"close"))
        self.assertIsNone(accounts.active_account(self.db,uid,200))
    def test_guest_options(self):
        uid = accounts.create_account(self.db,"Guest","guest",expires=200,guest_full=True,guest_close=True,now=100)
        self.assertTrue(all(accounts.permits(accounts.active_account(self.db,uid,100),a) for a in accounts.ACTIONS))
    def test_guest_requires_expiry(self):
        with self.assertRaises(ValueError):
            accounts.create_account(self.db,"Guest","guest",now=100)
    def test_disable(self):
        uid = accounts.create_account(self.db,"Resident","resident",now=100)
        self.db.execute("INSERT INTO account_credentials VALUES(?,?,?,?,?,?)",(b"id",uid,b"key",0,100,None))
        self.db.execute("INSERT INTO account_sessions VALUES(?,?,?,?,?,?)",("session",uid,b"id",0,100,100))
        accounts.disable_account(self.db,uid)
        self.assertIsNone(accounts.active_account(self.db,uid,100))
        self.assertEqual(self.db.execute("SELECT count(*) FROM account_sessions").fetchone()[0],0)
    def test_last_admin(self):
        uid = accounts.create_account(self.db,"Admin","admin",now=100)
        with self.assertRaises(ValueError):
            accounts.disable_account(self.db,uid)

if __name__ == "__main__":
    unittest.main()
