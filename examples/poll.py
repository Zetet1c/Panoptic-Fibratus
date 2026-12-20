"""One bounded, checkpointed SIEM poll. See docs/*_INTEGRATION.md."""

import argparse
import json
import os
import sys
import tempfile
import urllib.request
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode, urlsplit


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Configure the final HTTPS address. Redirects are disabled.")


def origin(key):
    value = os.environ[key].rstrip("/")
    url = urlsplit(value)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.path
        or url.query
        or url.fragment
    ):
        raise ValueError(
            f"{key} must be an HTTPS origin without credentials, path, query or fragment"
        )
    return value


def request(url, auth, body=None, mime="application/json"):
    headers = {"Authorization": auth, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = mime
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=30) as response:
        return json.load(response)


def normalize(source, feed, row):
    """Allowlist fields. Evidence, command lines and analyst notes stay in Panoptic."""
    event = {
        "id": f"{source}/api/v1/{feed}/{row['id']}",
        "dataset": f"panoptic.{feed}",
        "kind": "alert" if feed == "alerts" else "event",
    }
    doc = {"@timestamp": row["timestamp"], "event": event, "user": {"name": row["username"]}}
    if feed == "audit":
        event["action"] = row["action"]
        return doc
    event["created"] = row["received"]
    event["action"] = row["name"]
    doc["host"] = {"name": row["hostname"], "id": str(row["endpoint_id"])}
    doc["process"] = {
        "name": row["process"],
        "pid": row["pid"],
        "parent": {"name": row["parent"], "pid": row["ppid"]},
    }
    if feed == "alerts":
        doc["rule"] = {"name": row["name"]}
        doc["log"] = {"level": row["severity"]}
        doc["threat"] = {"tactic": {"name": row["tactic"]}}
        if row["technique"]:
            tid = row["technique"]
            technique = {"id": tid.split(".")[0]}
            if "." in tid:
                technique["subtechnique"] = {"id": tid}
            doc["threat"]["technique"] = technique
        doc["panoptic"] = {"status": row["status"]}
    else:
        doc["panoptic"] = {"category": row["category"]}
    return doc


def send(target, sink, feed, docs):
    if target == "stdout":
        for doc in docs:
            print(json.dumps(doc))
        sys.stdout.flush()
        return
    token = os.environ["SINK_TOKEN"]
    if target == "splunk":
        batch = [
            {
                "time": datetime.fromisoformat(d["@timestamp"]).timestamp(),
                "sourcetype": "panoptic:" + feed,
                "event": d,
            }
            for d in docs
        ]
        response = request(sink + "/services/collector/event", "Splunk " + token, ndjson(batch))
        if response.get("code") != 0:
            raise RuntimeError("Splunk HEC rejected the batch")
        return
    lines = []
    for doc in docs:
        lines.extend([{"create": {"_id": doc["event"]["id"]}}, doc])
    response = request(
        f"{sink}/logs-panoptic.{feed}-default/_bulk",
        "ApiKey " + token,
        ndjson(lines),
        "application/x-ndjson",
    )
    items = response["items"]
    if len(items) != len(docs) or any(i["create"]["status"] not in (201, 409) for i in items):
        raise RuntimeError(
            "Elastic rejected one or more documents. Check stream permissions and mappings."
        )


def ndjson(rows):
    return "".join(json.dumps(row) + "\n" for row in rows).encode()


def checkpoint(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        json.dump(data, file)
        file.flush()
        os.fsync(file.fileno())
    os.replace(file.name, path)


def poll(feed, target, path, pages):
    source = origin("PANOPTIC_URL")
    sink = origin("SINK_URL") if target != "stdout" else ""
    identity = {"source": source, "sink": sink, "feed": feed, "target": target}
    cursor = 0
    if path.exists():
        state = json.loads(path.read_text())
        if state["identity"] != identity:
            raise ValueError("Use a separate checkpoint for each source, feed and destination")
        cursor = state["cursor"]
    limit = 50
    for _ in range(pages):
        query = urlencode({"cursor": cursor, "limit": limit})
        page = request(f"{source}/api/v1/{feed}?{query}", "Bearer " + os.environ["PANOPTIC_KEY"])
        rows = page["items"]
        if not rows:
            break
        ids = [row["id"] for row in rows]
        if ids != sorted(set(ids)) or ids[0] <= cursor or ids[-1] != page["next_cursor"]:
            raise ValueError("Unexpected pagination. Check the API version.")
        send(target, sink, feed, [normalize(source, feed, row) for row in rows])
        cursor = page["next_cursor"]
        checkpoint(path, {"identity": identity, "cursor": cursor})
        print(f"{len(rows)} {feed} delivered, cursor {cursor}", file=sys.stderr)
        if len(rows) < limit:
            break


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("feed", choices=["alerts", "events", "audit"])
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--target", choices=["stdout", "elastic", "splunk"], default="stdout")
    parser.add_argument("--pages", type=int, default=10)
    args = parser.parse_args()
    try:
        poll(args.feed, args.target, args.checkpoint, args.pages)
    except (OSError, KeyError, RuntimeError, ValueError) as exc:
        sys.exit(f"Poll failed. {exc}")
