"""Whitelist public labels only. Never pass through arbitrary endpoint fields."""
import json, sys, time, uuid
from measure_routes import AS

def public(data, now):
    result = {}
    for node, row in data.items():
        if str(uuid.UUID(node)) != node:
            raise ValueError("Invalid public node ID")
        result[node] = {}
        for key in '123':
            pair = [None, None]
            for i, item in enumerate(row[key]):
                if item is None:
                    continue
                at, name = item['at'], item['name']
                if type(at) is int and now-32400000 < at <= now+30000 and name in AS.values():
                    pair[i] = dict(at=at, name=name)
            result[node][key] = pair
    if not result:
        raise ValueError("Empty response")
    return result

if __name__ == '__main__':
    json.dump(public(json.load(sys.stdin), time.time()*1000), sys.stdout, sort_keys=True)
