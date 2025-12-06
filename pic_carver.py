import re
import zlib
import cv2

from scapy.all import *

pictures_directory = os.path.expanduser("/<YourUserHome>/Pictures")
faces_directory = os.path.expanduser("/<YourUserHome>/Pictures")
pcap_file = "/<YourDirectory>/bhp.pcap"



def get_http_headers(http_payload):
	try:
		# Split the headers off if it is HTTP traffic
		headers_raw = http_payload[:http_payload.index("\r\n\r\n")+2]

		# Break out the headers
		headers = dict(re.findall(r"(?P<name>.*?): (?P<value>.*?)\r\n", headers_raw))
	except:
		return None

	if "Content-Type" not in headers:
		return None

	return headers


def extract_image(headers, http_payload):
	image = ""
	image_type = ""

	try:
		if "image" in headers['Content-Type']:

			# Grab the image type and image body
			image_type = headers['Content-Type'].split("/")[1]

			image = http_payload[http_payload.index("\r\n\r\n")+4:]

			# If we detect compression decompress the image
			try:
				if "Content-Encoding" in headers.keys():
					if headers['Content-Encoding'] == "gzip":
						image = zlib.decompress(image,16+zlib.MAX_WBITS)
					elif headers['Content-Encoding'] == "deflate":
						image = zlib.decompress(image)
			except:
				pass
	except Exception as e:
		return None
		print(e)

	return image, image_type



def faces_detected(path, file_name):
	img = cv2.imread(path)
	# Load the Haar Cascade classifier, a pre-trained modelo used to detect faces.
	cascade = cv2.CascadeClassifier("haarcascade_frontalface_alt.xml")
	rects = cascade.detectMultiScale(img, 1.3, 4, cv2.CASCADE_SCALE_IMAGE, (20,20))

	if len(rects) == 0:
		return False

	# Double the size of the detected box.
	rects[:, 2:] += rects[:, 2:]

	# Highlight the faces in the image
	for x1,y1,x2,y2 in rects:
		cv2.rectangle(img,(x1,y1), (x2,y2), (127,255,0),2)

	cv2.imwrite("%s%s-%s" % (faces_directory, pcap_file, file_name), img)

	return True






def http_assembler(pcap_file):


	carved_images = 0
	faces_count = 0

	a = rdpcap(pcap_file)

	sessions = a.sessions()

	for session in sessions:
		http_payload = b""

		for packet in sessions[session]:
			try:
				if packet[TCP].dport == 80 or packet[TCP].sport == 80:
					# Reassemble the stream
					http_payload += bytes(packet[TCP].payload)
			except:
				pass
		headers = get_http_headers(http_payload)

		if headers == None:
			continue


		image, image_type = extract_image(headers, http_payload)

		if image and image_type:

			# Store the image
			file_name = f"{pcap_file}-pic_carver_{carved_images}.{image_type}"

			with open(pictures_directory, "wb") as fd:
				fd.write(image)

			carved_images += 1

			# Now attempt face detection
			try:
				result = faces_count(filepath, file_name)

				if result:
					faces_count += 1
			except:
				pass

	return carved_images, faces_count




if __name__ == "__main__":
	carved_images, faces_count = http_assembler(pcap_file)

	print("Extracted: %d images" % carved_images)
	print("Detected: %d faces" % faces_count)