"""Splashtop AEM vulnerability ingest.

    client.py   talks to the Splashtop Open API, returns raw dicts
    ingest.py   writes those dicts into the staging table
    elevate.py  turns staged CVEs into a Risk

Read-only against Splashtop. Use a read-only Web API token.
"""
