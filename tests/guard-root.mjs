// Where the package is: packages/agentleisure-guard in this repository, the folder above tests/ in the package's own repository.
// A test that uses these two works in both, on every system and in a folder with spaces in its name.
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

const inMonorepo = new URL("../packages/agentleisure-guard/", import.meta.url);
const root = existsSync(new URL("cli.mjs", inMonorepo)) ? inMonorepo : new URL("../", import.meta.url);

/** For import(): the address of a file of the package. */
export const guardUrl = file => new URL(file, root).href;
/** For node:fs and child processes: its path. */
export const guardPath = file => fileURLToPath(guardUrl(file));
