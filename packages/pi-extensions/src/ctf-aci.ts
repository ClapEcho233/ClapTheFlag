import {
  defineTool,
  type ExtensionFactory,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { CtfExtensionContext } from "./context.js";

/**
 * `ext-ctf-aci` — Interactive stateful terminal tools (tmux-backed) for gdb, nc, ssh, REPLs.
 * Pure tool mechanics; intentionally contains zero prescriptive CTF solving playbooks.
 */
export function createCtfAciExtension(ctx: CtfExtensionContext): ExtensionFactory {
  return (pi) => {
    pi.registerTool(
      defineTool({
        name: "tty_open",
        label: "Open interactive TTY",
        description:
          "Start a stateful interactive terminal session inside the challenge container via tmux. Use this for gdb, nc/netcat interactive services, ssh, or interactive Python/Sage REPLs.",
        promptSnippet: "Open a stateful interactive terminal session (gdb, nc, ssh, REPL) via tmux",
        promptGuidelines: [
          "Use tty_open + tty_send for interactive programs (gdb, interactive nc, REPLs) instead of running them directly inside bash.",
        ],
        parameters: Type.Object({
          name: Type.String({ description: "Short session identifier, e.g. 'gdb1' or 'nc1'" }),
          command: Type.String({ description: "Command to launch in the interactive pane" }),
        }),
        execute: async (_id, params) => {
          const output = await ctx.sandbox.ttyOpen(params.name, params.command);
          return {
            content: [{ type: "text", text: output }],
            details: { session: params.name },
          };
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "tty_send",
        label: "Send input to interactive TTY",
        description:
          "Send text or a control key to an active tty_open session and return the updated terminal screen.",
        promptSnippet: "Send text or control keys to an open interactive TTY session",
        parameters: Type.Object({
          name: Type.String({ description: "Active TTY session name" }),
          input: Type.Optional(Type.String({ description: "Literal text to type into the pane" })),
          pressEnter: Type.Optional(Type.Boolean({ description: "Press Enter after input (default true)" })),
          specialKey: Type.Optional(
            Type.Union([
              Type.Literal("C-c"),
              Type.Literal("C-d"),
              Type.Literal("C-z"),
              Type.Literal("Escape"),
              Type.Literal("Enter"),
              Type.Literal("Tab"),
            ]),
          ),
          waitMs: Type.Optional(Type.Number({ minimum: 100, maximum: 10_000 })),
          lines: Type.Optional(Type.Number({ minimum: 10, maximum: 400 })),
        }),
        execute: async (_id, params) => {
          const output = await ctx.sandbox.ttySend(params.name, params.input ?? "", {
            pressEnter: params.pressEnter,
            specialKey: params.specialKey,
            waitMs: params.waitMs,
            lines: params.lines,
          });
          return {
            content: [{ type: "text", text: output }],
            details: { session: params.name },
          };
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "tty_read",
        label: "Read interactive TTY screen",
        description: "Capture the current screen buffer of an active interactive TTY session.",
        promptSnippet: "Read current screen output from an active TTY session",
        parameters: Type.Object({
          name: Type.String(),
          lines: Type.Optional(Type.Number({ minimum: 10, maximum: 400 })),
        }),
        execute: async (_id, params) => {
          const output = await ctx.sandbox.ttyRead(params.name, params.lines);
          return {
            content: [{ type: "text", text: output }],
            details: { session: params.name },
          };
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "tty_close",
        label: "Close interactive TTY",
        description: "Terminate an active interactive TTY session.",
        promptSnippet: "Close an active interactive TTY session",
        parameters: Type.Object({
          name: Type.String(),
        }),
        execute: async (_id, params) => {
          await ctx.sandbox.ttyClose(params.name);
          return {
            content: [{ type: "text", text: `Closed TTY session '${params.name}'.` }],
            details: { session: params.name },
          };
        },
      }),
    );
  };
}
