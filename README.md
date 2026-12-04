# RF4 Bite Alarm

A bite alarm for Russian Fishing 4. It rings when a fish bites, brings the game to the front,
tells you exactly which fish it is (name and weight) before you hook it, and shows **BITE NOW**
the moment the line clip shield breaks.

![Main window](screenshots/main-window.png)

## The overlay

A small window that stays on top of the game (F10 switches between it and the main window).

| | |
|---|---|
| ![Waiting for a fish](screenshots/overlay-in-water.png) | ![A fish bites](screenshots/overlay-bite.png) |
| ![Time to strike](screenshots/overlay-bite-now.png) | ![Fighting a fish](screenshots/overlay-fight.png) |
| ![Fish lost](screenshots/overlay-lost.png) | ![No game data](screenshots/overlay-no-data.png) |

## Download

Get `RF4BiteAlarm.exe` from the [latest release](../../releases/latest). It updates itself
when a new version comes out.

## Please read

- **Start the alarm app before Russian Fishing 4.** If the game was already running, the app
  can't read the fish: it says NO GAME DATA and offers to restart the game for you.
- Fish name & weight work with every kind of fishing.
- BITE NOW works with float and bottom fishing only, and only with the line clip on
  (Ctrl + / Ctrl −). After casting, don't reel in at all until BITE NOW appears.
- Set the game to **Borderless window** (game settings > Video > Mode). In fullscreen the app
  can't see the game window.
- Needs [Npcap](https://npcap.com) (the app offers to install it on first start).

## How it works

The app only reads. It listens to the game's network traffic on your own PC and looks at the
game window for the line-clip shield. It never touches the game's files or memory, never plays
for you, and never sends anything to the game server.

Use at your own risk.

## Hotkeys

F5 mark the strike moment · F7 fish left · F8 float dipped · F10 overlay · F11 mute
