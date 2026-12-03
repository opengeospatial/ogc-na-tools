import json
import tempfile
import unittest
from pathlib import Path

from rdflib import Graph, BNode, Literal, Namespace, RDF
from rdflib.compare import isomorphic

from ogc.na import ingest_json
from ogc.na.util import canonicalize_graph

EX = Namespace('http://example.com/')


def _build_graph(reverse: bool) -> Graph:
    g = Graph()
    g.bind('ex', EX)
    items = [Literal(f'item-{i}') for i in range(6)]
    for item in (reversed(items) if reverse else items):
        b = BNode()  # random label on every call
        g.add((EX.root, EX.part, b))
        g.add((b, RDF.type, EX.Part))
        g.add((b, EX.name, item))
    return g


class CanonicalizeGraphTest(unittest.TestCase):

    def test_serialization_is_reproducible(self):
        g1 = _build_graph(False)
        g2 = _build_graph(True)
        self.assertNotEqual(g1.serialize(format='ttl'), g2.serialize(format='ttl'))
        self.assertEqual(canonicalize_graph(g1).serialize(format='ttl'),
                         canonicalize_graph(g2).serialize(format='ttl'))

    def test_graph_content_and_prefixes_preserved(self):
        g = _build_graph(False)
        canonical = canonicalize_graph(g)
        self.assertTrue(isomorphic(g, canonical))
        self.assertIn('ex', dict((p, str(n)) for p, n in canonical.namespaces()))
        self.assertIn('ex:root', canonical.serialize(format='ttl'))

    def test_auto_generated_prefixes_are_deterministic(self):
        namespaces = [Namespace(f'http://example.org/ns{i}/') for i in range(5)]
        outputs = []
        for order in (namespaces, list(reversed(namespaces))):
            g = Graph()
            for ns in order:
                g.add((EX.root, ns.p, Literal('v')))
            outputs.append(canonicalize_graph(g).serialize(format='ttl'))
        self.assertEqual(outputs[0], outputs[1])
        # Numbered in URI order
        self.assertIn('@prefix ns1: <http://example.org/ns0/>', outputs[0])

    def test_source_graph_untouched(self):
        g = _build_graph(False)
        before = set(g)
        canonicalize_graph(g)
        self.assertEqual(before, set(g))

    def test_process_file_canonicalize_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            input_fn = tmp / 'in.json'
            input_fn.write_text(json.dumps({
                'items': [{'name': f'item-{i}'} for i in range(6)],
            }))
            context_fn = tmp / 'in.yml'
            context_fn.write_text(
                "context:\n"
                "  $:\n"
                "    '@vocab': http://example.com/\n"
            )
            outputs = []
            for i in range(2):
                ttl_fn = tmp / f'out{i}.ttl'
                ingest_json.process_file(input_fn, ttl_fn=ttl_fn, context_fn=context_fn,
                                         provenance_base_uri=False, canonicalize=True)
                outputs.append(ttl_fn.read_text())
            self.assertEqual(outputs[0], outputs[1])


if __name__ == '__main__':
    unittest.main()
