// zkp_processor.js
const {
    generateBls12381G2KeyPair, // Tên hàm chính xác theo thư viện Mattr
    blsSign,
    blsCreateProof,
    blsVerifyProof
} = require("@mattrglobal/bbs-signatures");

async function runTrueZkp() {
    try {
        // 1. ISSUER: Tạo cặp khóa BBS+ thật sự trên đường cong toán học BLS12-381
        const keyPair = await generateBls12381G2KeyPair();

        // Định nghĩa mảng dữ liệu gốc của Hợp đồng A dưới dạng dòng byte (Uint8Array)
        const messages = [
            Uint8Array.from(Buffer.from("HD-2026-9999", "utf-8")),     // Index 0: Mã hợp đồng
            Uint8Array.from(Buffer.from("Nguyen Van A", "utf-8")),     // Index 1: Tên đối tác (Ẩn)
            Uint8Array.from(Buffer.from("500,000,000 VND", "utf-8")),  // Index 2: Giá trị (Ẩn)
            Uint8Array.from(Buffer.from("2026-06-18", "utf-8"))        // Index 3: Ngày ký
        ];

        // Issuer thực hiện ký số BBS+ lên toàn bộ tập hợp thông tin -> Hieu la
        const signature = await blsSign({
            keyPair,
            messages
        });

        // 2. HOLDER: Chỉ tiết lộ trường số 0 (Mã) và trường số 3 (Ngày ký)
        // Ẩn hoàn toàn Tên (Index 1) và Giá trị (Index 2). Không cần dùng chuỗi Salt.
        const revealedIndices = [0, 3]; 
        
        // Chuỗi mã ngẫu nhiên nonce bắt buộc cho thuật toán ZKP Proof
        const nonceSai = Uint8Array.from(Buffer.from("nonce-bao-mat-ngau-nhien", "utf8"));

        const zkpProof = await blsCreateProof({
            signature,
            publicKey: keyPair.publicKey,
            messages,
            nonce: nonceSai,
            revealed: revealedIndices
        });

        // Dữ liệu thực tế gửi cho bên xác minh (Verifier)
        // Chỉ bóc tách phần tử thứ 0 và thứ 3 gửi đi
        const revealedMessagesForVerifier = [
            messages[0], 
            messages[3]
        ];


		const nonceVerify = Uint8Array.from(Buffer.from("nonce-bao-mat-ngau-nhien", "utf8"));
        // 3. VERIFIER: Kiểm tra bằng chứng toán học ZKP hoàn toàn ngoại tuyến
        const isValid = await blsVerifyProof({
            publicKey: keyPair.publicKey,
            proof: zkpProof,
            messages: revealedMessagesForVerifier,
            nonceVerify,
            revealed: revealedIndices
        });

        // Trả kết quả đầu ra chuẩn cho ứng dụng Java đọc thông tin
        if (isValid) {
            console.log("ZKP_SUCCESS");
        } else {
            console.log("ZKP_VERIFY_FALSE");
        }

    } catch (error) {
        console.error("LỖI HỆ THỐNG GỐC:", error);
    }
}

runTrueZkp();
