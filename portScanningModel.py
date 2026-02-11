#Bobby Hammel
#This code parses the json data from nmap scans and attempts to model it
import json
import pandas as pd
import matplotlib.pyplot as plt


def port_Data_parse(fileNames):  #Takes a list [scan.json] as input and returns a list of dicts of open ports
    count = 1
    combinedData = [] #Appended version of all data; returned at the end

    for file in fileNames:
        with open(file) as f:
            data = json.load(f)

        try: #If there isn't a ports section, we skip
            ports = data["nmaprun"]["host"]["ports"]["port"] #This accesses the port section in json files

            open_ports = [
                {
                    "hostName" : "vm" + str(count),
                    "port": int(p["+@portid"]),
                    "protocol": p["+@protocol"],
                    "service": p["service"]["+@name"],
                }
                for p in ports
                if p["state"]["+@state"] == "open"
            ]
            count += 1 #Count allows us to dynamically name VMs for host specific analysis
            combinedData += open_ports #combinedData (list) + open_ports (list)

        except:
            pass
        

    return combinedData



def show_services(open_ports):
    df = pd.DataFrame(open_ports)
    service_counts = df["service"].value_counts()
    service_counts.plot(kind="bar")
    plt.xlabel("Service")
    plt.ylabel("Count")
    plt.title("Exposed Services")
    plt.tight_layout()
    plt.show()



def ServiceStackedBar(open_ports):
    df = pd.DataFrame(open_ports)
    service_counts = (     #Create a df that's grouped by hostName and service
    df
    .groupby(["hostName", "service"])
    .size()
    .unstack(fill_value=0)
    )

    service_counts.plot(kind="bar", stacked=True) #Plots the df in a stacked bar graph
    plt.xlabel("Host")
    plt.ylabel("Number of Open Ports")
    plt.title("Services of Each Host")
    plt.tight_layout()
    plt.show()



def categorize_service(service): #Breaks services into generalized categories
    if service in ["http", "https"]:
        return "Web"
    elif service in ["ssh", "telnet", "rdp"]:
        return "Remote Access"
    elif service in ["mysql", "postgresql", "mongodb"]:
        return "Database"
    elif service in ["ftp", "smb", "nfs"]:
        return "File Sharing"
    else:
        return "Other"



def categoryStackedBar(open_ports):  #Takes a list of open ports to plot with pandas (pd)
    df = pd.DataFrame(open_ports)
    df["category"] = df["service"].apply(categorize_service)

    category_counts = (
    df
    .groupby(["hostName", "category"])
    .size()
    .unstack(fill_value=0)
    )
    
    category_counts.plot(kind="bar", stacked = True)
    plt.xlabel("Host")
    plt.ylabel("Number of Open Ports")
    plt.title("Service Type by Host")
    plt.tight_layout()
    plt.show()



open_ports = port_Data_parse(["scan.json", "scanDVL2.json"])


ServiceStackedBar(open_ports)
categoryStackedBar(open_ports)



"""
for port in open_ports:
    print(port["port"], port["service"]) 
"""