#!/usr/bin/env bun
import { render } from "@opentui/solid";
import { App } from "./App";

await render(() => <App />, {
  useMouse: true,
  selectionBg: "#3a3a3a",
  selectionFg: "#ffffff",
});
