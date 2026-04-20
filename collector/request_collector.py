class RequestCollector:

    def parse_request(self, log):

        request = {
            "ip": log["ip"],
            "url": log["url"],
            "method": log["method"],
            "params": log["params"],
            "headers": log["headers"]
        }

        return request
