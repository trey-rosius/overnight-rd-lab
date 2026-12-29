from __future__ import annotations

import unittest

from pqc_lab.probes import (
    build_tls13_client_hello,
    generate_x25519mlkem768_key_share,
    run_loopback_probe,
)


class TestProbes(unittest.TestCase):
    def test_x25519mlkem768_key_share_is_1216_bytes(self) -> None:
        share = generate_x25519mlkem768_key_share()
        self.assertEqual(len(share), 1216)
        _, meta = build_tls13_client_hello("probe.sqll.local", "hybrids_only")
        self.assertEqual(meta["key_share_lengths"]["X25519MLKEM768"], 1216)

    def test_loopback_probes_cover_table4_and_table5_findings(self) -> None:
        cdn = run_loopback_probe("cdn_edge_frontend", "hybrids_only")
        self.assertEqual(cdn["tls_probe"]["warranted_verdict"], "hybrid_selected")
        self.assertEqual(cdn["tls_probe"]["selected_group"], "X25519MLKEM768")
        self.assertTrue(cdn["ssh_kexinit_probe"]["pq_advertised"])

        # Table 5 exception: token service follows client order
        tok_classic = run_loopback_probe("ibm_token_service", "x25519_then_hybrid")
        self.assertEqual(tok_classic["tls_probe"]["warranted_verdict"], "classical_selected")
        self.assertEqual(tok_classic["tls_probe"]["selected_group"], "X25519")

        # HelloRetryRequest for SecP256r1MLKEM768
        hrr = run_loopback_probe("retry_only_p256_mlkem", "hybrids_only")
        self.assertEqual(hrr["tls_probe"]["warranted_verdict"], "hybrid_requested_in_retry")
        self.assertEqual(hrr["tls_probe"]["selected_group"], "SecP256r1MLKEM768")

        # Table 4 bug: TLS 1.2-only returns protocol_version (70), NOT classical_only
        tls12 = run_loopback_probe("tls12_only_legacy", "hybrids_only")
        self.assertEqual(
            tls12["tls_probe"]["warranted_verdict"], "offer_rejected_protocol_version"
        )
        self.assertTrue(tls12["tls_probe"]["conflation_bug_detected"])

        # Plain TCP -> inconclusive
        tcp = run_loopback_probe("non_tls_tcp_banner", "hybrids_only")
        self.assertEqual(tcp["tls_probe"]["warranted_verdict"], "inconclusive")
