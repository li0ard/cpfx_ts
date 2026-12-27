import { describe, test, expect } from "bun:test";
import { proceed_pfx, type ExportOids } from "../src";
import { EXPECTED_KEY256, EXPECTED_KEY512, EXPECTED_OIDS256, EXPECTED_OIDS512 } from "./data/results";

const proceedTest = async (fileName: string, expectedKey: Uint8Array<ArrayBuffer>, oids: ExportOids) => {
    const file = await Bun.file(`tests/data/${fileName}.pfx`).bytes();
    const result = await proceed_pfx(file, "qawsqaws");
    expect(result.privateKey).toStrictEqual(expectedKey);
    expect(result.oids).toStrictEqual(oids);
}

describe("cpfx", () => {
    test("256 bit", async () => proceedTest(
        "256_qawsqaws",
        EXPECTED_KEY256, EXPECTED_OIDS256
    ), 5000);

    test("512 bit", async () => proceedTest(
        "512_qawsqaws",
        EXPECTED_KEY512, EXPECTED_OIDS512
    ), 5000);
});