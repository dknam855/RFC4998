package com.example.rfc4998;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.File;

public class ZkpContractTest {
    public static void main(String[] args) {
        try {
            System.out.println("=== 1. JAVA BACKEND: KÍCH HOẠT XÁC MINH ZKP THẬT SỰ ===");
            System.out.println("[Java] Đang gọi luồng Node.js xử lý toán học đường cong Elliptic (BBS+)...");

            // Cấu hình đường dẫn chạy file node ngầm
            // Nếu file js nằm ở thư mục khác, bạn thay "." bằng đường dẫn cụ thể (ví dụ: "C:\\Users\\dknam")
            String directoryPath = "."; 
            
            ProcessBuilder processBuilder = new ProcessBuilder("node", "C:\\Users\\dknam\\zkp_processor.js");
            processBuilder.directory(new File(directoryPath));
            
            // Kích hoạt tiến trình chạy ngầm
            Process process = processBuilder.start();

            // Đọc luồng dữ liệu (Hàm console.log) trả về từ Node.js
            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            String line;
            boolean isZkpValid = false;

            while ((line = reader.readLine()) != null) {
                // Java bắt từ khóa thành công từ Node.js trả về
                if ("ZKP_SUCCESS".equals(line.trim())) {
                    isZkpValid = true;
                }
            }

            // Chờ tiến trình Node.js hoàn thành hoàn toàn
            int exitCode = process.waitFor();

            System.out.println("\n=== 2. KẾT QUẢ XÁC MINH TRÊN LỚP ỨNG DỤNG JAVA ===");
            if (exitCode == 0 && isZkpValid) {
                System.out.println("=> TRẠNG THÁI: HỢP LỆ (True ZKP Proof is VALID)!");
                System.out.println("=> Kết luận nghiệp vụ: Hợp đồng A có chữ ký số gốc của Issuer hoàn toàn chính xác.");
                System.out.println("=> Bảo mật: Hệ thống Verifier của bạn đã xác thực xong mà không hề biết Tên đối tác và Giá trị hợp đồng.");
            } else {
                System.out.println("=> TRẠNG THÁI: THẤT BẠI (Bằng chứng giả mạo hoặc lỗi hệ thống)!");
            }

        } catch (Exception e) {
            System.err.println("Lỗi kết nối tiến trình: " + e.getMessage());
            e.printStackTrace();
        }
    }
}

