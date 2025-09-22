import requests
import base64

def get_token(fmc_ip, username, password):

    from urllib3.exceptions import InsecureRequestWarning
    from urllib3 import disable_warnings
    disable_warnings(InsecureRequestWarning)

    credintials = f"{username}:{password}"
    credintials_bytes = credintials.encode("ascii")
    credintials_b64_bytes = base64.b64encode(credintials_bytes)
    credintials_b64 = credintials_b64_bytes.decode("ascii")

    url = f"https://{fmc_ip}//api/fmc_platform/v1/auth/generatetoken"
    payload = {}
    headers = {
    'Authorization': f'Basic {credintials_b64}'
    }
    print("Requesting Token...")
    try:
        response = requests.request("POST", url, headers=headers, data = payload, verify=False)
    except requests.exceptions.InvalidURL:
        print("Invalid Url")
        return None
    except requests.exceptions.ConnectTimeout:
        print("Timeout")
        return None
    print(response)
    if(response == "<Response [200]>"):
        req_headers = ('X-auth-access-token', 'X-auth-refresh-token', 'Domain_UUID')
        result = {key: response.headers.get(key) for key in req_headers}
        return result
    else:
        print("Error: Not Found")
        return None

def refresh_token(fmc_ip, access_token, refresh_token):

    from urllib3.exceptions import InsecureRequestWarning
    from urllib3 import disable_warnings
    disable_warnings(InsecureRequestWarning)

    url = f"https://{fmc_ip}//api/fmc_platform/v1/auth/refreshtoken"
    payload = {}
    headers = {
    'X-auth-access-token': access_token,
    'X-auth-refresh-token': refresh_token
    }

    response = requests.request("POST", url, headers=headers, data = payload, verify=False)
    
    req_headers = ('X-auth-access-token', 'X-auth-refresh-token', 'Domain_UUID')
    result = {key: response.headers.get(key) for key in req_headers}

    return result

def get_acp_list(fmc_ip, token):

    url = f"https://{fmc_ip}//api/fmc_config/v1/domain/{token["Domain_UUID"]}/policy/accesspolicies"
    payload = {}
    headers = {
    'X-auth-access-token': f'{token['X-auth-access-token']}',
    'X-auth-refresh-token': f'{token['X-auth-refresh-token']}'
    }

    response = requests.request("GET", url, headers=headers, data = payload, verify=False)
    data = response.json()
    AccessPolicy = []
    for policy in data["items"]:
        AccessPolicy.append(policy["id"])

    return AccessPolicy

def get_acessRules(fmc_ip, token, policy_id):

    url = f"https://{fmc_ip}//api/fmc_config/v1/domain/{token["Domain_UUID"]}/policy/accesspolicies/{policy_id}/accessrules?expanded=true&offset=0&limit=1000"
    payload = {}
    headers = {
    'X-auth-access-token': f'{token['X-auth-access-token']}',
    'X-auth-refresh-token': f'{token['X-auth-refresh-token']}'
    }

    response = requests.request("GET", url, headers=headers, data = payload, verify=False)
    data = response.json()
    
    Rules = []
    for rule in data["items"]:
        row = []
        row.append(rule["metadata"]["accessPolicy"]["name"])
        row.append(rule["metadata"]["category"])
        row.append(rule["metadata"]["ruleIndex"])
        row.append(rule["name"])
        try:
            row.append(";".join(x["name"] for x in rule["sourceZones"]["objects"]))
        except KeyError:
            row.append("any")
        try:
            row.append(";".join(x["name"] for x in rule["destinationZones"]["objects"]))
        except KeyError:
            row.append("any")
        try:
            row.append(";".join(x["name"] for x in rule["sourceNetworks"]["objects"]))
        except KeyError:
            row.append("any")
        try:
            row.append(";".join(x["name"] for x in rule["destinationNetworks"]["objects"]))
        except KeyError:
            row.append("any")
        try:
            apps = rule["applications"]["inlineApplicationFilters"]
        except KeyError:
            row.append("any")
        else:
            a = ""
            for x in apps:
                if "search" in x:
                    a += x["search"] + ";"
                elif "tags" in x:
                    a += ";".join(i["name"] for i in x["tags"])
            row.append(a)
        try:
            row.append(";".join(x["name"] for x in rule["sourcePorts"]["objects"]))
        except KeyError:
            row.append("any")
        try:
            row.append(";".join(x["name"] for x in rule["destinationPorts"]["objects"]))
        except KeyError:
            row.append("any")
        row.append(rule["action"])
        Rules.append(row)

    return Rules