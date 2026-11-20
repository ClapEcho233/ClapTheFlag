#!/usr/bin/env node
import { Command } from "commander";
import { PACKAGE_NAME as CORE_PKG } from "@claptheflag/core";

const program = new Command();

program
  .name("ctf")
  .description("ClapTheFlag autonomous Jeopardy CTF Agent CLI")
  .version("0.1.0");

program
  .command("status")
  .description("Verify ClapTheFlag workspace wiring")
  .action(() => {
    console.log(`ClapTheFlag CLI ready (core=${CORE_PKG})`);
  });

program.parse();
