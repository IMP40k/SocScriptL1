import requests
import json

class det_VT:

    def __init__(self, API_key_vt):
        self.headers = {"x-apikey": API_key_vt}

    def detchek_url(self, data):

        url_id = data["meta"]["url_info"]["id"]

        url_report = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=self.headers
        )

        if url_report.status_code != 200:
            print("VirusTotal details error:",
                  url_report.status_code)
            return

        url_data = url_report.json()
        attrs = url_data["data"]["attributes"]

        print("\n" + "=" * 50)
        print("VIRUSTOTAL URL DETAILS")
        print("=" * 50)

        # --------------------------------------------------
        # URL INFO
        # --------------------------------------------------

        print("\n[URL INFO]")

        print("URL:",
              attrs.get("url"))

        print("Final URL:",
              attrs.get("last_final_url"))

        print("Title:",
              attrs.get("title"))

        print("Category:",
              attrs.get("web_category"))

        print("TLD:",
              attrs.get("tld"))

        # --------------------------------------------------
        # REPUTATION
        # --------------------------------------------------

        print("\n[REPUTATION]")

        votes = attrs.get("total_votes", {})

        print("Reputation:",
              attrs.get("reputation"))

        print("Harmless votes:",
              votes.get("harmless", 0))

        print("Malicious votes:",
              votes.get("malicious", 0))

        # --------------------------------------------------
        # VT STATS
        # --------------------------------------------------

        print("\n[ANALYSIS STATS]")

        stats = attrs.get("last_analysis_stats", {})

        print("Harmless:",
              stats.get("harmless", 0))

        print("Malicious:",
              stats.get("malicious", 0))

        print("Suspicious:",
              stats.get("suspicious", 0))

        print("Undetected:",
              stats.get("undetected", 0))

        print("Timeout:",
              stats.get("timeout", 0))

        # --------------------------------------------------
        # THREATS
        # --------------------------------------------------

        threats = attrs.get("threat_names")

        if threats:

            print("\n[THREAT NAMES]")

            for threat in threats:
                print("-", threat)

        # --------------------------------------------------
        # CATEGORIES
        # --------------------------------------------------

        categories = attrs.get("categories", {})

        if categories:

            print("\n[CATEGORIES]")

            for vendor, category in categories.items():
                print(f"{vendor}: {category}")

        # --------------------------------------------------
        # TRACKERS
        # --------------------------------------------------

        trackers = attrs.get("trackers", {})

        if trackers:

            print("\n[TRACKERS]")

            for tracker in trackers.keys():
                print("-", tracker)

        # --------------------------------------------------
        # META
        # --------------------------------------------------

        meta = attrs.get("html_meta", {})

        print("\n[META]")

        print(
            "Description:",
            meta.get("description", ["N/A"])[0]
        )

        print(
            "OG Title:",
            meta.get("og:title", ["N/A"])[0]
        )

        # --------------------------------------------------
        # HTTP
        # --------------------------------------------------

        print("\n[HTTP]")

        print(
            "Response Code:",
            attrs.get("last_http_response_code")
        )

        print(
            "Content Length:",
            attrs.get("last_http_response_content_length")
        )

        # --------------------------------------------------
        # HEADERS
        # --------------------------------------------------

        headers = attrs.get(
            "last_http_response_headers",
            {}
        )

        print("\n[SERVER]")

        print(
            "Server:",
            headers.get("server", "Unknown")
        )

        print(
            "Content-Type:",
            headers.get("content-type", "Unknown")
        )

        # --------------------------------------------------
        # SECURITY HEADERS
        # --------------------------------------------------

        print("\n[SECURITY HEADERS]")

        print(
            "HSTS:",
            "YES"
            if headers.get("strict-transport-security")
            else "NO"
        )

        print(
            "CSP:",
            "YES"
            if headers.get("content-security-policy")
            else "NO"
        )

        print(
            "X-Frame-Options:",
            headers.get("x-frame-options", "NO")
        )

        print(
            "X-Content-Type-Options:",
            headers.get(
                "x-content-type-options",
                "NO"
            )
        )
