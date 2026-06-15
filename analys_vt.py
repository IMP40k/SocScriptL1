import time
import requests
import pandas as pd
import json

class analysVT:

    def __init__(self, API_key_vt):
        self.headers = {"x-apikey": API_key_vt}

    def check_url(self, URL):

        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=self.headers,
            data={"url": URL}
        )

        analysis_id = response.json()["data"]["id"]


        print("Analysis ID:", analysis_id)
        while True:

            result = requests.get(
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers=self.headers
            )

            data = result.json()

            status = data["data"]["attributes"]["status"]

            print("Статус:", status)

            if status == "completed":
                return data

            time.sleep(5)

    def pad(self, data):
        results = data["data"]["attributes"]["results"]

        rows = []
        for engine, info in results.items():
            rows.append({
                "Движок": engine,
                "Категория": info['category'],
                "Результат": info['result']

            })
        sus_rows = []
        for engine, info in results.items():
            if info["category"] in ('malicious', 'suspicious'):
                sus_rows.append({
                    "Движок": engine,
                    "Категория": info['category'],
                    "Результат": info['result']

                })
        df = pd.DataFrame(rows)
        ff = pd.DataFrame(sus_rows)
        print(df, "\n")
        print(ff, "\n")



    @staticmethod
    def status_mal(data):

        stats = data["data"]["attributes"]["stats"]

        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
        undetected = stats["undetected"]
        harmless = stats["harmless"]

        total = malicious + harmless + undetected + suspicious

        if total == 0:
            return

        print(
            f"Clean: {harmless / total * 100:.2f}%\n"
            f"Malicious: {malicious / total * 100:.2f}%\n"
            f"Suspicious: {suspicious / total * 100:.2f}%\n"
            f"Undetected: {undetected / total * 100:.2f}%\n"
        )
