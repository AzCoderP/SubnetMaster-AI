# How to Send/Share Your SubnetMaster AI Website

## 1. Run the Website Locally (already running if you see this)

Double click:
- `start-http.bat`   (recommended for sharing)

Then the site runs at:
- http://127.0.0.1:5000
- http://localhost:5000

## 2. Share with people on the same WiFi (No extra tools)

Find your LAN IP (usually starts with 192.168) and give this link:

http://YOUR-LAN-IP:5000

Example: http://192.168.1.2:5000

## 3. Send a Public HTTPS Link (Works from anywhere) — Use ngrok (Free)

This gives you a link like: https://abc123.ngrok-free.app

### Step-by-step:

1. Go to https://ngrok.com and sign up (free)

2. Download ngrok for Windows

3. Unzip the file and remember the folder (e.g. C:\ngrok)

4. Open a new PowerShell or CMD and run:

   cd C:\ngrok
   .\ngrok.exe config add-authtoken YOUR_TOKEN_HERE

5. Make sure your SubnetmasterAI is running (use start-http.bat)

6. In a NEW terminal, run:

   .\ngrok.exe http 5000

7. Copy the **https** link that appears (it will look like https://something.ngrok-free.app)

8. Send that link to anyone!

Note: The link works as long as you keep both the Flask server and ngrok running.

## Tips

- The site is for demo/learning — not production.
- If you want a permanent link, we can deploy it to Render or Railway for free.

Enjoy sharing your project! 🚀
