import unittest
from app.parser import fallback_zone_from_ip, parse_zeek_conn_line, parse_zeek_dns_line


class TestZeekParser(unittest.TestCase):
    def test_zone_mapping(self):
        self.assertEqual(fallback_zone_from_ip("10.10.0.66"), "internet")
        self.assertEqual(fallback_zone_from_ip("10.20.0.10"), "dmz")
        self.assertEqual(fallback_zone_from_ip("10.30.0.10"), "data_zone")
        self.assertEqual(fallback_zone_from_ip("10.40.0.99"), "office_lan")
        self.assertEqual(fallback_zone_from_ip("10.50.0.10"), "mgmt_zone")

    def test_parse_conn_json(self):
        line = (
            '{"ts":1733883300.5,"uid":"CYx9k12AbCdEf","id.orig_h":"10.30.0.10",'
            '"id.orig_p":51234,"id.resp_h":"10.10.0.77","id.resp_p":443,'
            '"proto":"tcp","service":"ssl","orig_bytes":1500,"resp_bytes":500,'
            '"duration":1.25,"conn_state":"SF"}'
        )
        parsed = parse_zeek_conn_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["uid"], "CYx9k12AbCdEf")
        self.assertEqual(parsed["total_bytes"], 2000)
        self.assertEqual(parsed["service"], "ssl")

    def test_parse_dns_json(self):
        line = (
            '{"ts":1733883301.0,"uid":"Cdns12345","id.orig_h":"10.40.0.11",'
            '"id.orig_p":53112,"id.resp_h":"10.10.0.77","id.resp_p":53,'
            '"proto":"udp","query":"abcd1234.exfil.lab-c2.local","qtype_name":"TXT"}'
        )
        parsed = parse_zeek_dns_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["service"], "dns")
        self.assertEqual(parsed["dns_query"], "abcd1234.exfil.lab-c2.local")
        self.assertEqual(parsed["dns_qtype"], "TXT")


if __name__ == "__main__":
    unittest.main()