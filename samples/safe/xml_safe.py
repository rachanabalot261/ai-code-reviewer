import xml.etree.ElementTree as StandardTree

from defusedxml import ElementTree
from lxml import etree


def parse_config(xml_string: str) -> dict:
    """Parse XML configuration uploaded by user."""
    root = ElementTree.fromstring(xml_string)
    return {child.tag: child.text for child in root}


def feed_titles(data: bytes) -> list:
    """Texts of a feed."""
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return [item.text for item in etree.fromstring(data, parser)]


# The parser of the standard library does not load external entities. It raises ParseError.
def order_items(text: str) -> list:
    """Items of an order."""
    return [item.text for item in StandardTree.fromstring(text)]
