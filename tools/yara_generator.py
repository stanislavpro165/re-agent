"""
YARA Generator Tool: Automated rule generation from analysis results.

Creates YARA rules based on:
- Identified packer signatures
- Suspicious API imports
- Embedded C2 indicators (URLs, IPs, domains)
- High-entropy section characteristics
- Custom byte patterns discovered during analysis
"""

import logging
from typing import Dict, Any, Optional, List
from datetime import datetime

logger = logging.getLogger("re-agent.tools.yara")


class YaraGenerator:
    """Generates YARA rules from analysis findings."""

    def __init__(self):
        self.rule_count = 0

    def generate_from_analysis(self,
                               analysis_results: Dict[str, Any]) -> List[Dict]:
        """Generate YARA rules from full analysis context.

        Args:
            analysis_results: Complete analysis report dict.

        Returns:
            List of generated YARA rule objects.
        """
        rules = []

        # Rule from packer detection
        summary = analysis_results.get("summary", {})
        packer = summary.get("packer", "")
        if packer and packer not in ("", "Standard PE"):
            rules.append(self._make_packer_rule(packer))

        # Rule from C2 indicators
        indicators = analysis_results.get("indicators", {})
        c2 = indicators.get("c2", [])
        urls = [i["value"] for i in c2 if i.get("type") == "url"]
        if urls:
            rules.append(self._make_c2_url_rule(urls))

        domains = [i["value"] for i in c2 if i.get("type") == "domain"]
        if domains:
            rules.append(self._make_c2_domain_rule(domains))

        # Rule from analysis agent findings
        analysis = analysis_results.get("analysis", {})
        if isinstance(analysis, dict):
            for rule in analysis.get("yara_rules", []):
                rules.append(rule)

        return rules

    def _make_packer_rule(self, packer: str) -> Dict:
        self.rule_count += 1
        name = re.sub(r'[^a-z0-9_]', '_', packer.lower().replace(' ', '_'))
        return {
            "name": f"packer_{name}",
            "type": "packer",
            "rule": (
                f"rule Packer_{name} {{\n"
                f"  meta:\n"
                f"    description = \"Detects {packer} packer\"\n"
                f"    author = \"RE-Agent Framework\"\n"
                f"    date = \"{datetime.utcnow().strftime('%Y-%m-%d')}\"\n"
                f"    packer = \"{packer}\"\n"
                f"  strings:\n"
                f"    $sig = \"{packer}\" nocase\n"
                f"  condition:\n"
                f"    $sig\n"
                f"}}"
            ),
        }

    def _make_c2_url_rule(self, urls: List[str]) -> Dict:
        self.rule_count += 1
        strings_block = "\n    ".join(
            f'$url{i} = "{u}" nocase'
            for i, u in enumerate(urls[:10])
        )
        return {
            "name": "c2_embedded_urls",
            "type": "c2",
            "rule": (
                f"rule C2_Embedded_URLs {{\n"
                f"  meta:\n"
                f"    description = \"Detects embedded C2 URLs\"\n"
                f"    author = \"RE-Agent Framework\"\n"
                f"    date = \"{datetime.utcnow().strftime('%Y-%m-%d')}\"\n"
                f"  strings:\n"
                f"    {strings_block}\n"
                f"  condition:\n"
                f"    any of them\n"
                f"}}"
            ),
        }

    def _make_c2_domain_rule(self, domains: List[str]) -> Dict:
        self.rule_count += 1
        strings_block = "\n    ".join(
            f'$domain{i} = "{d}" nocase'
            for i, d in enumerate(domains[:10])
        )
        return {
            "name": "c2_embedded_domains",
            "type": "c2",
            "rule": (
                f"rule C2_Embedded_Domains {{\n"
                f"  meta:\n"
                f"    description = \"Detects embedded C2 domains\"\n"
                f"    author = \"RE-Agent Framework\"\n"
                f"    date = \"{datetime.utcnow().strftime('%Y-%m-%d')}\"\n"
                f"  strings:\n"
                f"    {strings_block}\n"
                f"  condition:\n"
                f"    any of them\n"
                f"}}"
            ),
        }


import re
