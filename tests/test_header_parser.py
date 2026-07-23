from pathlib import Path

import pytest

from phishlab.header_parser import analyze_headers

FIXTURES = Path(__file__).parent / "fixtures" / "eml"


@pytest.fixture
def phish_result():
    return analyze_headers(FIXTURES / "phish_paypal_spoof.eml")


@pytest.fixture
def benign_result():
    return analyze_headers(FIXTURES / "benign_newsletter.eml")


class TestPhishSample:
    def test_auth_results_all_fail(self, phish_result):
        auth = phish_result.auth_results
        assert auth.spf == "fail"
        assert auth.dkim == "fail"
        assert auth.dmarc == "fail"
        assert not auth.fully_authenticated

    def test_reply_to_mismatch_detected(self, phish_result):
        # Return-Path shares the spoofed sending domain here, so only
        # Reply-To (a different throwaway domain) should trigger a mismatch.
        kinds = {a.kind for a in phish_result.anomalies}
        assert "reply_to_mismatch" in kinds

    def test_auth_failures_flagged_high_severity(self, phish_result):
        fail_anomalies = [a for a in phish_result.anomalies if a.kind.endswith("_fail")]
        assert {a.kind for a in fail_anomalies} == {"spf_fail", "dkim_fail", "dmarc_fail"}
        assert all(a.severity == "high" for a in fail_anomalies)

    def test_basic_fields_extracted(self, phish_result):
        assert phish_result.from_addr == "no-reply@secure-paypa1-verify.tk"
        assert phish_result.from_display_name == "PayPal Security"
        assert phish_result.reply_to_addr == "recovery-support@mail-response-center.tk"
        assert phish_result.subject == "Urgent: Your account has been limited"
        assert "j.smith@example-corp.com" in phish_result.to_addrs
        assert len(phish_result.received_chain) == 1


class TestBenignSample:
    def test_auth_results_all_pass(self, benign_result):
        assert benign_result.auth_results.fully_authenticated

    def test_no_high_severity_anomalies(self, benign_result):
        high = [a for a in benign_result.anomalies if a.severity == "high"]
        assert high == []

    def test_no_mismatch_anomalies(self, benign_result):
        kinds = {a.kind for a in benign_result.anomalies}
        assert "reply_to_mismatch" not in kinds
        assert "return_path_mismatch" not in kinds

    def test_basic_fields_extracted(self, benign_result):
        assert benign_result.from_addr == "newsletter@example-corp.com"
        assert benign_result.reply_to_addr == "newsletter@example-corp.com"
