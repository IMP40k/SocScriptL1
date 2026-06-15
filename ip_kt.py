import requests
import pandas as pd
import json

class ipkt:
    def __init__(self, API_key_kt):
        self.headers = {"x-api-key": API_key_kt}
    def chek_ip_kt(self,ipCheckKT):
        response = requests.get(
            f"https://opentip.kaspersky.com/api/v1/search/ip?request={ipCheckKT}",
            headers= self.headers
        )
        print("Status:", response.status_code)
        print("Response:", response.text)

        return response.json()

    def reportipkt(self, data):
        info = data["IpGeneralInfo"]
        net = data["IpWhoIs"]["Net"]

        print("Статус:", info["Status"])
        print("Zone:", data["Zone"])

        print("Country:", info["CountryCode"])
        print("HitsCount:", info["HitsCount"])
        print("FirstSeen:", info["FirstSeen"])
        print("IP:", info["Ip"])

        print("\nWHOIS")

        print("Name:", net["Name"])
        print("Created:", net["Created"])
        print("Changed:", net["Changed"])

        print("RangeStart:", net["RangeStart"])
        print("RangeEnd:", net["RangeEnd"])
