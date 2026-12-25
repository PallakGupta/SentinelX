# SentinelX | Lab 1 — Investigate a login sequence

This is a single-user local training app. All 12 logins are fictional. It reads a CSV once at startup. It has no live collection, authentication or automatic response. Keep it on localhost and use synthetic data only.

## 1. Run it in Windows PowerShell

Extract the ZIP and open the directory containing app.py in VS Code. Choose Terminal > New Terminal. Use Python 3.11 or newer.

```powershell
py --version
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe app.py
```

If py is unavailable, try python for the first two commands. No activation is needed. Open http://127.0.0.1:8000 and keep the terminal running. Ctrl+C stops the app. For later runs repeat only the last command. If port 8000 is occupied, run .\.venv\Scripts\python.exe -m uvicorn app:app --port 8001 and open port 8001 instead.

## 2. Follow the evidence

Expand All 12 source events. Find IDs 2, 3, 4, 6, 7 and 8. They share arun, 203.0.113.9 and plant-gateway. ID 5 falls within the same time period but belongs to Mira on another device. The first failure and the success are 200 seconds apart.

Select Investigating, write a note and save. Refresh to check persistence. An example handoff follows.

> Five failures preceded a successful login to plant-gateway at 09:04:20 UTC. The account owner could have mistyped a password. Verify the session with Arun through an established contact channel and request device and multi-factor authentication records. Escalate if the user denies the session.

The lab contains no MFA or device ownership evidence. A match alone cannot establish who logged in.

## 3. Tune one parameter

Predict the queue size before each change. At 3 failures you see Arun and Isha. At 5 only Arun appears. At 6 neither appears. In this exercise, suppose Isha confirms the attempts and a device record independently supports her explanation. Record that as a simulated benign outcome. More matches mean more work. You need labelled outcomes to tell whether a rule improved.

## 4. Read the code in order

1. logins.csv contains one event per row, with unique IDs and UTC timestamps.
2. detector.py sorts events, ignores repeated IDs and keeps a queue of failures for each account, IP and host. On each event it removes failures older than five minutes. Success ends the sequence even when the threshold was missed. Events at the same second retain file order.
3. test_detector.py shows eight examples of expected behaviour. Run the tests after changes.
4. app.py serves the dashboard. GET /api/lab?threshold=5 returns events and matches. PUT /api/reviews/8 saves the latest decision and note for event 8 in SQLite. Explore http://127.0.0.1:8000/docs while the server runs.
5. index.html displays the queue and submits reviews. Save edits before switching. Reviews remain associated with the success ID across thresholds. Use fresh IDs for new scenarios.

## 5. Make your first change

In test_detector.py add this method inside LoginTests and run the tests again.

```python
    def test_three_failures_are_below_default(self):
        isha = [e for e in self.events if e["user"] == "isha"]
        self.assertFalse(detect(isha))
        self.assertEqual(len(detect(isha, 3)), 1)
```

Then change the success time for ID 8 in the CSV to 09:06:01Z, retaining the date. Restart the app. At threshold 5 the queue should be empty. Explain which failure expired. Restore 09:04:20Z before rerunning the original tests because they depend on this fixture.

## Next milestone

Add a second synthetic source containing device verification events. Link records by a shared session ID and show missing evidence explicitly. Keep the original detection independent so you can compare results before and after enrichment.
