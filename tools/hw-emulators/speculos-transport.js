// Test-only preload (node -r) for an unmodified build of cardano-hw-cli: the
// Ledger transport it opens is Speculos' APDU socket instead of a USB HID device.
// Nothing else of the tool changes; the USB layer itself is therefore NOT tested.
// SPO_HW_SPECULOS=host:port names the socket (the wrapper script sets it, because
// spo gives the tool a minimal environment).
'use strict'
const Module = require('module')

const [host, port] = (process.env.SPO_HW_SPECULOS || '').split(':')
if (!host || !port) {
  console.error('speculos-transport: SPO_HW_SPECULOS=host:port is not set')
  process.exit(3)
}

// SPO_HW_LOG names a file that gets every argument vector as one JSON line.
if (process.env.SPO_HW_LOG) {
  require('fs').appendFileSync(process.env.SPO_HW_LOG, JSON.stringify(process.argv.slice(2)) + '\n')
}

const HID = '@ledgerhq/hw-transport-node-hid-noevents'
const load = Module._load
Module._load = function (request, parent, isMain) {
  if (request !== HID) return load.apply(this, arguments)
  const Speculos = load.call(this, '@ledgerhq/hw-transport-node-speculos', parent, false).default
  return {
    __esModule: true,
    default: {
      list: async () => ['speculos'],
      open: async () => Speculos.open({host, apduPort: Number(port)}),
    },
  }
}
