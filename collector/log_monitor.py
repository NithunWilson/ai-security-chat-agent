import time
from ml_engine.inference_engine import InferenceEngine

engine = InferenceEngine()


def monitor_log(file):

    with open(file) as f:

        f.seek(0, 2)

        while True:

            line = f.readline()

            if not line:
                time.sleep(1)
                continue

            request = parse_log(line)

            alerts = engine.scan(request)

            if alerts:

                print("ALERT:", alerts)


def parse_log(line):

    parts = line.split()

    return {
        "ip": parts[0],
        "url": parts[6],
        "params": ""
    }
