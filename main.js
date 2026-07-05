// main.js
// Electron main process. Starts the local Express server (which talks to
// Snort via server/snortBridge.js) and opens a BrowserWindow pointed at it.
//
// Port note: this app is reserved on 8095 to avoid clashing with the rest
// of the Flipocity Electron suite (Sarasota 8091, Pinellas 8092,
// Treasure Coast 8093, Indian River 8094 planned).

const { app, BrowserWindow, shell } = require('electron');
const path = require('path');

const PORT = process.env.AEGIS_PORT || 8095;

// Boot the API/static server in-process. It exports a start() function
// so we control exactly when it listens.
const startServer = require('./server');

let mainWindow;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 820,
    minWidth: 960,
    minHeight: 640,
    backgroundColor: '#060D1A',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  mainWindow.loadURL(`http://localhost:${PORT}`);

  // Open any external links (e.g. docs) in the OS browser, not inside the app.
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });
}

app.whenReady().then(async () => {
  await startServer(PORT);
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
