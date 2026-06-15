import pandas as pd
import requests

class hashKt:
    def __init__(self, API_key_kt):
        self.headers = {"x-api-key": API_key_kt}

    def hashchkkt(self,file_hashkt):
        response = requests.get(
            f"https://opentip.kaspersky.com/api/v1/search/hash?request={file_hashkt}",
            headers = self.headers
        )

        print("Status:", response.status_code)
        print("Response:", response.text)

        return response.json()
    def reporthashkt(self,data):
        info = data["FileGeneralInfo"]

        print ("Cтатус", info["FileStatus"])
        print("Zone", data["Zone"])

        print("Sha1", info["Sha1"])
        print("Md5", info["Md5"])
        print("Sha256", info["Sha256"])

        pp = pd.DataFrame(data["DetectionsInfo"])
        print(pp)
        print("FirstSeen", info["FirstSeen"])
        print("LastSeen", info["LastSeen"])
        print("Size", info["Size"])
        print("Type", info["Type"])
        print("HitsCount", info["HitsCount"])


