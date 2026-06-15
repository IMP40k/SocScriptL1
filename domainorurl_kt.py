import requests

class domainorurlkt:
    def __init__(self, API_key_kt):
        self.headers = {"x-api-key": API_key_kt}

    def domaiankt(self, domain):
        response = requests.get(
        f"https://opentip.kaspersky.com/api/v1/search/domain?request={domain}",
            headers=self.headers,
        )

        return response.json()

    def report_domain(self, data):
        info = data["DomainGeneralInfo"]
        whois = data["DomainWhoIsInfo"]

        print("Zone:", data["Zone"])
        print("Domain:", info["Domain"])
        print("FilesCount:", info["FilesCount"])
        print("UrlsCount:", info["UrlsCount"])
        print("HitsCount:", info["HitsCount"])

        print("\nWHOIS")
        print("Created:", whois["Created"])
        print("Updated:", whois["Updated"])
        print("Expires:", whois["Expires"])
        print("Registrar:", whois["Registrar"]["Info"])
        print("Organization:", whois["RegistrationOrganization"])

    def urlkt(self, url):
        response = requests.get(
            f"https://opentip.kaspersky.com/api/v1/search/url?request={url}",
            headers=self.headers,
            timeout=20
        )

        print("KT Status:", response.status_code)

        if not response.text:
            print("Empty response from Kaspersky")
            return None

        try:
            return response.json()

        except Exception:
            print("Response:")
            print(response.text[:1000])
            return None
    def report_url(self, data):
        info = data["UrlGeneralInfo"]
        whois = data["UrlDomainWhoIs"]

        print("Zone:", data["Zone"])
        print("URL:", info["Url"])
        print("Host:", info["Host"])
        print("FilesCount:", info["FilesCount"])
        print("Ipv4Count:", info["Ipv4Count"])

        print("\nWHOIS")
        print("Created:", whois["Created"])
        print("Updated:", whois["Updated"])
        print("Expires:", whois["Expires"])
        print("Organization:", whois["RegistrationOrganization"])