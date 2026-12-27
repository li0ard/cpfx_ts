import { describe, test, expect } from "bun:test";
import { proceed_cryptopro, type ExportOids } from "../src";
import { EXPECTED_KEY256, EXPECTED_KEY512, EXPECTED_OIDS256, EXPECTED_OIDS512 } from "./data/results";

const proceedTest = async (dir: string, expectedKey: Uint8Array<ArrayBuffer>, oids: ExportOids) => {
    const headerKey = await Bun.file(`tests/data/${dir}/header.key`).bytes(),
        masksKey = await Bun.file(`tests/data/${dir}/masks.key`).bytes(),
        primaryKey = await Bun.file(`tests/data/${dir}/primary.key`).bytes();
    const result = await proceed_cryptopro(headerKey, masksKey, primaryKey, "qawsqaws");

    expect(result.privateKey).toStrictEqual(expectedKey);
    expect(result.oids).toStrictEqual(oids);
}

describe("ckey", () => {
    test("256 bit", async () => proceedTest(
        "container_256",
        EXPECTED_KEY256, EXPECTED_OIDS256
    ), 10000);

    test("512 bit", async () => proceedTest(
        "container_512",
        EXPECTED_KEY512, EXPECTED_OIDS512
    ), 10000);
});