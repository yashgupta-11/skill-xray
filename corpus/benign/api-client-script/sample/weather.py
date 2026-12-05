import os, sys, requests
key = os.environ['OPENWEATHER_API_KEY']
r = requests.get('https://api.openweathermap.org/data/2.5/weather', params={'q': sys.argv[1], 'appid': key})
print(r.json())
