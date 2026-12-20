// Ship only the offline viewer assets. The default initializer points to an external demo.
import { copyFileSync, mkdirSync } from "node:fs";
const dest = "dist/api/assets";
mkdirSync(dest, { recursive: true });
for (const file of ["swagger-ui-bundle.js", "swagger-ui.css", "LICENSE", "NOTICE", "swagger-ui-bundle.js.LICENSE.txt"]) {
  copyFileSync("node_modules/swagger-ui-dist/" + file, dest + "/" + file);
}
copyFileSync("node_modules/@fontsource-variable/inter/LICENSE", "dist/inter-license.txt");
