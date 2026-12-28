import io
import xml.sax
from xml.sax.handler import ContentHandler, feature_external_ges

from lxml import etree

PARSER_OPTIONS = {"resolve_entities": True, "no_network": True}


def parse_config(xml_string: str) -> dict:
    """Parse XML configuration uploaded by user."""
    parser = etree.XMLParser(resolve_entities=True, no_network=False)  # expect: XXE
    root = etree.fromstring(xml_string.encode(), parser=parser)
    return {child.tag: child.text for child in root}


def feed_titles(data: bytes) -> list:
    """Texts of a feed."""
    events = etree.iterparse(io.BytesIO(data), resolve_entities=True)  # expect: XXE
    return [element.text for _, element in events]


class TextCollector(ContentHandler):
    def __init__(self):
        super().__init__()
        self.parts = []

    def characters(self, content):
        self.parts.append(content)


def document_text(data: bytes) -> str:
    """All text of an XML document."""
    collector = TextCollector()
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)  # expect: XXE
    parser.setContentHandler(collector)
    parser.parse(io.BytesIO(data))
    return "".join(collector.parts)


# The dangerous option is set in a dictionary somewhere else.
def order_items(data: bytes) -> list:
    """Items of an order."""
    parser = etree.XMLParser(**PARSER_OPTIONS)  # expect: XXE
    return [item.text for item in etree.fromstring(data, parser)]
