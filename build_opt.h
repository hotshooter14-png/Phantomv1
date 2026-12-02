name: Build ESP32 Firmware
on: [push, workflow_dispatch]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Compile Sketch
        uses: arduino/compile-sketches@v1
        with:
          fqbn: esp32:esp32:esp32s3
          platforms: |
            - name: esp32:esp32
              source-url: https://espressif.github.io/arduino-esp32/package_esp32_index.json
          libraries: |
            - name: NimBLE-Arduino
          sketch-paths: |
            - .
      - name: Upload Artifact
        uses: actions/upload-artifact@v4
        with:
          name: ESP32-Firmware-Bin
          path: build/*/*.bin
