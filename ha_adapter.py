"""Backend-only, read-only HA client. Not loaded by the simulation server."""
import json
import ssl
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from urllib.parse import urlsplit

ENTITIES=("cover.front_gate","cover.pedestrian_gate","input_datetime.gate_last_opened")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

class HAReadClient:
    def __init__(self,origin,token,transport=None):
        parsed=urlsplit(origin)
        if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("","/") or parsed.query or parsed.fragment:
            raise ValueError("Require a fixed HTTPS origin")
        if not token or "\r" in token or "\n" in token:
            raise ValueError("Missing/invalid token")
        self._origin=origin.rstrip("/")
        self._token=token
        self._transport=transport or self._fetch

    def _fetch(self,url,headers):
        opener=build_opener(HTTPSHandler(context=ssl.create_default_context()),NoRedirect())
        with opener.open(Request(url,headers=headers),timeout=3) as response:
            raw=response.read(65537)
            if len(raw)>65536: raise ValueError("Oversized HA response")
            return json.loads(raw)

    def snapshot(self):
        """No state is returned unless both cover states are valid and fetched."""
        result={}
        for entity in ENTITIES:
            data=self._transport(self._origin+"/api/states/"+entity,{"Authorization":"Bearer "+self._token,"Accept":"application/json"})
            if data.get("entity_id")!=entity or not isinstance(data.get("state"),str):
                raise ValueError("Invalid HA response")
            if entity.startswith("cover.") and data["state"] not in ("open","closed","opening","closing"):
                raise ValueError("Unknown gate state")
            result[entity]=data["state"]
        return result
