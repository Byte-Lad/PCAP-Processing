# PCAP-Processing


This project implements an HTTP image carver, capable of analyzing network packets captured in a PCAP file, reconstructing HTTP
streams, and extrating images tranmitted by the traffic. After retrieving each image, the script uses OpenCV to identify possible
faces in the extracted figures, applying a pre-trained Haar Cascade classifier.
