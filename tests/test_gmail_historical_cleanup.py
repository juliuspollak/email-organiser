"""No-network Gmail historical unread Promotions clean-up contract tests.

Tests protect payments, stars and already archived mail. Unlike earlier
classification-only tests these verify the actual Gmail API operations.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import organiser


class Response:
    def __init__(self, value=None):
        self.value=value
        self.content=b"{}" if value is not None else b""
    def raise_for_status(self):
        return None
    def json(self):
        return self.value if self.value is not None else {}


class FakeGmail:
    def __init__(self, rows, query_has_more=False):
        self.headers={}
        self.rows=rows
        self.requests=[]
        self.query_has_more=query_has_more

    def request(self, method, url, **kwargs):
        self.requests.append((method,url,kwargs))
        path=url.split("/users/me")[-1]
        if method=="GET" and path=="/profile":
            return Response({"emailAddress":"me@example.com"})
        if method=="GET" and path=="/labels":
            return Response({"labels":[{"name":"EO Promotions","id":"Label_EO"},
                                       {"name":"EO Low Priority","id":"Label_Low"}]})
        if method=="GET" and path=="/messages":
            return Response({"messages":[{"id":key} for key in self.rows],
                             **({"nextPageToken":"page_2"} if self.query_has_more else {})})
        if method=="GET" and path.startswith("/messages/"):
            key=path.split("/")[-1]
            if key not in self.rows:
                raise AssertionError(key)
            labels,subject=self.rows[key]
            return Response({"labelIds":labels,"payload":{"headers":[
                {"name":"From","value":"Outlet <deals@example.com>"},
                {"name":"Subject","value":subject},
                {"name":"List-Unsubscribe","value":"<https://example.com/unsub>"}
            ]}})
        if method=="POST" and path=="/messages/batchModify":
            return Response(None)
        raise AssertionError((method,path))

    def batch_operations(self):
        return [kwargs["json"] for method,url,kwargs in self.requests
                if method=="POST" and url.endswith("/messages/batchModify")]


class HistoricalGmailTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        (self.base/"gmail_token.json").write_text("{}")
        patch_base=patch.object(organiser,"BASE",self.base)
        patch_base.start()
        self.addCleanup(patch_base.stop)
        self.opts,mode=organiser.current_options()
        self.prefs={"senders":{},"domains":{}}

    def run_clean(self,rows):
        fake=FakeGmail(rows)
        class Cred:
            valid=True
            scopes=[organiser.GMAIL_MODIFY_SCOPE]
            token="fake"
        with patch.object(organiser.Credentials,"from_authorized_user_file",return_value=Cred()),patch.object(
            organiser.requests,"Session",return_value=fake):
            result=organiser.gmail_historical_cleanup(
                {"gmail_email":"me@example.com"},self.prefs,{},self.opts)
        return fake,result

    def test_old_unread_promotion_in_inbox_is_archived_and_marked_read(self):
        fake,result=self.run_clean({
            "p1":(["INBOX","UNREAD","CATEGORY_PROMOTIONS"],"Flash sale 50% off")
        })
        self.assertEqual(result["archived"],1)
        self.assertEqual(result["marked_read"],1)
        self.assertEqual(fake.batch_operations(),[{
            "ids":["p1"],"addLabelIds":["Label_EO"],
            "removeLabelIds":["INBOX","UNREAD"]
        }])
        get_queries=[kw["params"] for method,url,kw in fake.requests
                     if method=="GET" and url.endswith("/messages")]
        self.assertEqual(get_queries[0]["q"],"category:promotions is:unread older_than:30d")

    def test_already_archived_unread_promotion_is_just_marked_read(self):
        fake,result=self.run_clean({
            "archived":(["UNREAD","CATEGORY_PROMOTIONS"],"Flash sale 50% off")
        })
        self.assertEqual(result["archived"],0)
        self.assertEqual(result["marked_read"],1)
        self.assertEqual(fake.batch_operations(),[{
            "ids":["archived"],"removeLabelIds":["UNREAD"]
        }])

    def test_invoice_starred_spam_and_wrong_category_are_protected(self):
        fake,result=self.run_clean({
            "invoice":(["INBOX","UNREAD","CATEGORY_PROMOTIONS"],"Your tax invoice"),
            "star":(["INBOX","UNREAD","STARRED","CATEGORY_PROMOTIONS"],"Flash sale 50% off"),
            "spam":(["INBOX","UNREAD","SPAM","CATEGORY_PROMOTIONS"],"Flash sale 50% off"),
            "updates":(["INBOX","UNREAD","CATEGORY_UPDATES"],"Flash sale 50% off")
        })
        self.assertEqual(result["marked_read"],0)
        self.assertEqual(result["protected"],4)
        self.assertFalse(fake.batch_operations())

    def test_mixed_batch_only_changes_safe_messages(self):
        fake,result=self.run_clean({
            "safe":(["INBOX","UNREAD","CATEGORY_PROMOTIONS"],"Flash sale 50% off"),
            "private":(["UNREAD","CATEGORY_PROMOTIONS"],"Your password reset"),
            "archived":(["UNREAD","CATEGORY_PROMOTIONS"],"Flash sale 50% off"),
        })
        self.assertEqual(result["marked_read"],2)
        self.assertEqual(result["protected"],1)
        self.assertEqual(len(fake.batch_operations()),2)

    def test_old_low_priority_update_can_be_archived_and_marked_read(self):
        fake=FakeGmail({
            "daily":(["INBOX","UNREAD","CATEGORY_UPDATES"],"Weekly stats")
        })
        class Cred:
            valid=True
            scopes=[organiser.GMAIL_MODIFY_SCOPE]
            token="fake"
        with patch.object(organiser.Credentials,"from_authorized_user_file",return_value=Cred()),patch.object(
            organiser.requests,"Session",return_value=fake):
            result=organiser.gmail_historical_cleanup(
                {"gmail_email":"me@example.com"},self.prefs,{},self.opts,
                max_per_run=200,kind="updates")
        self.assertEqual(result["archived"],1)
        self.assertEqual(fake.batch_operations(),[{
            "ids":["daily"],"addLabelIds":["Label_Low"],
            "removeLabelIds":["INBOX","UNREAD"]
        }])
        get_queries=[kw["params"] for method,url,kw in fake.requests
                     if method=="GET" and url.endswith("/messages")]
        self.assertEqual(get_queries[0]["q"],"category:updates is:unread older_than:90d")

    def test_update_with_account_notice_cannot_be_marked_read(self):
        fake=FakeGmail({
            "account":(["INBOX","UNREAD","CATEGORY_UPDATES"],"Security alert on your account"),
            "invoice":(["INBOX","UNREAD","CATEGORY_UPDATES"],"Invoice payment reminder")
        })
        class Cred:
            valid=True
            scopes=[organiser.GMAIL_MODIFY_SCOPE]
            token="fake"
        with patch.object(organiser.Credentials,"from_authorized_user_file",return_value=Cred()),patch.object(
            organiser.requests,"Session",return_value=fake):
            result=organiser.gmail_historical_cleanup(
                {"gmail_email":"me@example.com"},self.prefs,{},self.opts,
                max_per_run=200,kind="updates")
        self.assertEqual(result["marked_read"],0)
        self.assertEqual(result["protected"],2)
        self.assertFalse(fake.batch_operations())

    def test_does_not_change_sender_preferences_or_options(self):
        fake,result=self.run_clean({})
        self.assertEqual(result["marked_read"],0)
        self.assertFalse(fake.batch_operations())
        self.assertTrue((self.base/"backlog_progress.json").exists())


if __name__=="__main__":
    unittest.main()
