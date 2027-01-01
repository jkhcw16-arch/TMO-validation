import json,sys,time
from rdflib import Graph, Namespace, Literal, RDF
from pyshacl import validate
E=Namespace("urn:comparison:")
cases=json.load(open(sys.argv[1]))
g=Graph()
for i,c in enumerate(cases):
 n=E[str(i)]
 g.add((n,RDF.type,E.Case))
 for k in ("measure","threshold","edge"): g.add((n,E[k],Literal(c[k])))
shapes=Graph().parse(data="""@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix e: <urn:comparison:> .
e:Shape a sh:NodeShape ; sh:targetClass e:Case ;
 sh:sparql [ sh:select """SELECT $this WHERE {
 $this <urn:comparison:measure> ?m ; <urn:comparison:threshold> ?t ; <urn:comparison:edge> ?e .
 FILTER ((?m < ?t && ?e != 1) || (?m >= ?t && ?e != 0))
 }""" ] .
""",format="turtle")
start=time.perf_counter()
_,report,_=validate(g,shacl_graph=shapes)
ms=(time.perf_counter()-start)*1000
SH=Namespace("http://www.w3.org/ns/shacl#")
bad=set(report.objects(None,SH.focusNode))
assert all((E[str(i)] not in bad)==c["expected"] for i,c in enumerate(cases))
print(json.dumps(dict(engine="pySHACL",cases=len(cases),correct=len(cases),ms=ms)))
