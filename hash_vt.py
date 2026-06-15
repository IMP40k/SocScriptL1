import requests


class hashVt:
    def __init__(self, API_key_vt):
        self.headers = {"x-apikey": API_key_vt}

    def hashchk (self, file_hash):
        response = requests.get(
        f"https://www.virustotal.com/api/v3/files/{file_hash}",
        headers=self.headers
        )

        return response.json()

    def reporthash (self, data):
        ttrs = data["data"]["attributes"]
        print ("MD5", ttrs.get("md5"))
        print("Sha1", ttrs.get("sha1"))
        print("sha256", ttrs.get("sha256"))
        print("Names", ttrs.get("names"))
        print("size", ttrs.get("size"))
        print("type", ttrs.get("type_description"))
        print("Stats:")
        print(ttrs.get("last_analysis_stats"))

    @staticmethod
    def statusmal(data):
        stas = data["data"]["attributes"]["last_analysis_stats"]

        malicious = stas["malicious"]
        suspicious = stas["suspicious"]
        undetected = stas["undetected"]
        harmless = stas["harmless"]

        total = malicious + harmless + undetected + suspicious

        if total == 0:
            return

        print(
            f"Clean: {harmless / total * 100:.2f}%\n"
            f"Malicious: {malicious / total * 100:.2f}%\n"
            f"Suspicious: {suspicious / total * 100:.2f}%\n"
            f"Undetected: {undetected / total * 100:.2f}%\n"
        )