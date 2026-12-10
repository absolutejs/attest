import { describe, expect, test } from "bun:test";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { manifest } from "../src/manifest";

describe("manifest schemas", () => {
  test("settings is a typebox 1.x object schema", () => {
    expect(Type.IsObject(manifest.settings)).toBe(true);
    expect(Value.Default(manifest.settings, {})).toEqual({});
  });

  test("every tool input is a typebox 1.x schema", () => {
    for (const [name, tool] of Object.entries(manifest.tools ?? {})) {
      expect({
        accepted: Type.IsObject(tool.input) || Type.IsUnion(tool.input),
        tool: name,
      }).toEqual({ accepted: true, tool: name });
    }
  });
});
