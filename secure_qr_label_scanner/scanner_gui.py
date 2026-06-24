# requirements: pip install PyQt5
import os
os.environ["QT_AUTO_SCREEN_SCALE_FACTOR"] = "1"  # Enable automatic scaling for high-DPI displays

from PyQt5.QtWidgets import QApplication, QWidget, QLabel, QPushButton, QVBoxLayout, QFileDialog, QTextEdit
from PyQt5.QtGui import QFont
import sys
from courier_scanner import scan_and_validate

class QRScanner(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Secure QR Label Scanner")
        self.setStyleSheet("background-color: #f0f4f8;")
        self.setFixedSize(500, 350)

        # Layout
        layout = QVBoxLayout()

        # Title Label
        title = QLabel("🔒 Secure Courier QR Scanner")
        title.setFont(QFont("Arial", 20, QFont.Bold))
        title.setStyleSheet("color: #2d3748;")
        layout.addWidget(title)

        # Result Display
        self.result = QTextEdit()
        self.result.setReadOnly(True)
        self.result.setStyleSheet("background: #fff; border-radius: 8px; padding: 10px;")
        layout.addWidget(self.result)

        # Scan Button
        scan_btn = QPushButton("Scan QR Image")
        scan_btn.setFont(QFont("Arial", 14))
        scan_btn.setStyleSheet("background-color: #3182ce; color: white; border-radius: 6px; padding: 8px 16px;")
        scan_btn.clicked.connect(self.browse_and_scan)
        layout.addWidget(scan_btn)

        # Set Layout
        self.setLayout(layout)

    def browse_and_scan(self):
        """Open a file dialog to select a QR code image and validate it."""
        file_path, _ = QFileDialog.getOpenFileName(self, "Open QR Image", "", "PNG Files (*.png)")
        if file_path:
            try:
                result = scan_and_validate(file_path)
                self.result.setText(result)
            except Exception as e:
                self.result.setText(f"Error: {e}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = QRScanner()
    window.show()
    sys.exit(app.exec_())