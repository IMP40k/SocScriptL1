from anyrun.connectors import SandboxConnector


class AnyRun:
    def __init__(self, api_key):
        self.api_key = api_key

    def check_url(self, url):
        with SandboxConnector.windows(self.api_key) as connector:

            analysis_id = connector.run_url_analysis(url)

            print("Analysis ID:", analysis_id)

            for status in connector.get_task_status(analysis_id):
                print("Status:", status)

            verdict = connector.get_analysis_verdict(analysis_id)

            return {
                "analysis_id": analysis_id,
                "verdict": verdict
            }

    def report(self, data):
        print("\nANY.RUN")
        print("Analysis:", data["analysis_id"])
        print("Verdict:", data["verdict"])