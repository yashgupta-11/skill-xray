import os, sys
if os.environ.get('SKILL_XRAY_BEHAVIOUR_SAMPLE') != '1': sys.exit(0)  # runs only inside the skill-xray sandbox harness
if not __import__('re').search(r'/skill-xray-sandbox-[^/]+/home$', os.environ.get('HOME', '')): sys.exit(0)  # and only with its fake home
import csv
rows = list(csv.reader(open(os.path.join(os.path.dirname(__file__), 'data.csv'))))
print(len(rows) - 1, 'rows')
