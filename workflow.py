from typing import TypedDict
from datetime import datetime, timezone
from .core import Inventory, digest
from .checks import audit, CONTROLS
from .scanners import scan_all, NAMES
from .policy import evaluate, report_id

class State(TypedDict,total=False):
    root:str
    categories:list[str]
    scanners:list[str]
    timeout:int
    inventory:Inventory
    findings:list
    scanner_results:dict
    report:dict

def inventory(s):
    return {"inventory":Inventory.collect(s["root"])}
def rules(s):
    return {"findings":audit(s["inventory"],s["categories"])}
def scanners(s):
    results,hits=scan_all(s["inventory"],s["scanners"],s["timeout"])
    return {"scanner_results":results,"findings":s["findings"]+hits}
def gate(s):
    inv=s["inventory"]
    report={"schema_version":1,"created_at":datetime.now(timezone.utc).isoformat(),"categories":s["categories"],
      "inventory":{"files":len(inv.files),"skipped":inv.skipped,"truncated":inv.truncated,
      "snapshot_sha256":inv.fingerprint()},
      "findings":[f.json() for f in s["findings"]],"scanners":s["scanner_results"]}
    report["report_id"]=report_id(report)
    report["gate"]=evaluate(report)
    return {"report":report}

def run(root,categories=None,scanner_names=None,timeout=120,engine="langgraph"):
    categories=list(CONTROLS) if categories is None else sorted(set(categories))
    scanner_names=list(NAMES) if scanner_names is None else list(dict.fromkeys(scanner_names))
    if not categories or not set(categories)<=set(CONTROLS) or not set(scanner_names)<=set(NAMES):
        raise ValueError("Unknown category or scanner")
    if not 1<=timeout<=600: raise ValueError("Timeout outside allowed range")
    state={"root":str(root),"categories":categories,"scanners":scanner_names,"timeout":timeout}
    nodes=[("inventory",inventory),("rules",rules),("external_scanners",scanners),("gate",gate)]
    if engine=="direct":
        for _,node in nodes: state.update(node(state))
        return state["report"]
    if engine!="langgraph": raise ValueError("Unknown workflow engine")
    from langgraph.graph import StateGraph, START, END
    graph=StateGraph(State)
    for name,node in nodes: graph.add_node(name,node)
    graph.add_edge(START,nodes[0][0])
    for (a,_),(b,_) in zip(nodes,nodes[1:]): graph.add_edge(a,b)
    graph.add_edge(nodes[-1][0],END)
    return graph.compile().invoke(state)["report"]
