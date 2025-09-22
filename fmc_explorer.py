import api_requests
from getpass import getpass
from csv import writer
from time import strftime

fmc_ip = input("FMC IP Address: ")
username = input("Username: ")
password = getpass()

token = api_requests.get_token(fmc_ip, username, password)
if(token == None):
    print("Failed to obtain token.")
    exit(1)
else:
    print("Successfully obtained token.")
AccessPolicies = api_requests.get_acp_list(fmc_ip, token)

Rules = []
for policy in AccessPolicies:
    Rules.extend(api_requests.get_acessRules(fmc_ip, token, policy))
fields = ["AccessPolicy", "Category", "#", "Name", "Source Zones", "Dest Zones", "Source Networks", "Dest Networks", "Applications", "Source Ports", "Dest Ports", "Action"]
with open(f"fmc_export_{strftime("%Y%m%d-%H%M%S")}.csv", "w", newline='') as csvfile:
    writer = writer(csvfile)
    writer.writerow(fields)
    writer.writerows(Rules)
