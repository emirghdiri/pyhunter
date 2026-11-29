"""Étape 5 du pipeline : rapports JSON et HTML avec correspondance MITRE ATT&CK."""

from .html_report import ecrire_html, generer_html
from .json_report import construire, ecrire_json

__all__ = ["construire", "ecrire_json", "ecrire_html", "generer_html"]
