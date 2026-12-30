"""Photo EXIF: the reader, blanked GPS, the upload endpoint, and the image-URL path."""
import io
import unittest
from unittest import mock

from helpers import (FivetTestCase, main, build_jpeg, build_plain_jpeg, build_png, real_position,
                     exifread_available)

BLANKED = "Location data was present but blanked."
NEED = unittest.skipUnless(exifread_available(), "ExifRead is not installed (run: pip install -r requirements.txt)")


@NEED
class GpsRules(FivetTestCase):
    def read(self, gps=None, **kw):
        state, lines = main.read_exif_summary(build_jpeg(gps=gps, **kw))
        self.assertEqual("ok", state)
        return "\n".join(lines)

    def assert_blanked(self, text):
        self.assertIn("GPS:           no valid position in the file", text)
        self.assertIn(BLANKED, text)
        self.assertIn("Get the original file by cable or from the phone's cloud backup.", text)
        self.assertNotIn("maps?q=", text)
        self.assertNotIn("Map:", text)

    def test_real_position_shows_coordinates_and_map(self):
        text = self.read(real_position())
        self.assertIn("35.083333, -106.650000", text)
        self.assertIn("https://www.google.com/maps?q=35.083333,-106.650000", text)
        self.assertNotIn(BLANKED, text)

    def test_no_gps_tags_says_not_recorded(self):
        text = self.read(None)
        self.assertIn("GPS:           not recorded", text)
        self.assertNotIn(BLANKED, text)
        self.assertNotIn("maps?q=", text)

    def test_zero_zero_is_blanked(self):
        g = real_position()
        g.update(lat=[(0, 1), (0, 1), (0, 1)], lon=[(0, 1), (0, 1), (0, 1)])
        self.assert_blanked(self.read(g))

    def test_zero_denominators_are_blanked(self):
        g = real_position()
        g.update(lat=[(35, 0), (5, 0), (0, 0)], lon=[(106, 0), (39, 0), (0, 0)])
        self.assert_blanked(self.read(g))

    def test_latitude_out_of_range_is_blanked(self):
        g = real_position()
        g["lat"] = [(95, 1), (0, 1), (0, 1)]
        self.assert_blanked(self.read(g))

    def test_longitude_out_of_range_is_blanked(self):
        g = real_position()
        g["lon"] = [(200, 1), (0, 1), (0, 1)]
        self.assert_blanked(self.read(g))

    def test_minutes_out_of_range_is_blanked(self):
        g = real_position()
        g["lat"] = [(35, 1), (75, 1), (0, 1)]
        self.assert_blanked(self.read(g))

    def test_missing_hemisphere_is_blanked(self):
        g = real_position()
        del g["lat_ref"]
        self.assert_blanked(self.read(g))

    def test_a_hemisphere_that_is_not_n_s_e_or_w_is_blanked(self):
        for key, bad in (("lat_ref", "X"), ("lon_ref", "Q"), ("lat_ref", "E")):
            g = real_position()
            g[key] = bad
            self.assert_blanked(self.read(g))

    def test_south_and_west_give_negative_coordinates_north_and_east_positive(self):
        g = real_position()
        g.update(lat_ref="S", lon_ref="E")
        text = self.read(g)
        self.assertIn("-35.083333, 106.650000", text)
        g.update(lat_ref="N", lon_ref="W")
        self.assertIn("35.083333, -106.650000", self.read(g))

    def test_only_one_of_latitude_and_longitude_present_is_blanked_not_absent(self):
        g = real_position()
        del g["lon"], g["lon_ref"]
        self.assert_blanked(self.read(g))

    def test_zero_latitude_with_real_longitude_is_still_a_position(self):
        g = real_position()
        g["lat"] = [(0, 1), (0, 1), (0, 1)]
        text = self.read(g)
        self.assertIn("0.000000, -106.650000", text)
        self.assertNotIn(BLANKED, text)

    def test_fix_time_is_shown_when_present(self):
        text = self.read(real_position())
        self.assertIn("GPS fix time:  2026-12-20 14:30:05 UTC  (as stored in the file)", text)

    def test_fix_time_is_shown_even_when_position_is_blanked(self):
        g = real_position()
        g.update(lat=[(0, 1), (0, 1), (0, 1)], lon=[(0, 1), (0, 1), (0, 1)])
        text = self.read(g)
        self.assert_blanked(text)
        self.assertIn("GPS fix time:  2026-12-20 14:30:05 UTC", text)

    def test_zero_date_is_ignored(self):
        g = real_position()
        g.update(date="0000:00:00", time=[(0, 1), (0, 1), (0, 1)])
        self.assertNotIn("GPS fix time", self.read(g))

    def test_date_without_time_is_labelled(self):
        g = {"date": "2026:12:20"}
        self.assertIn("2026-12-20 (time not recorded)", self.read(g))

    def test_other_fields_are_read_as_stored(self):
        text = self.read(None, make="FakeMake", model="FakeModel 9", taken="2026:03:04 05:06:07")
        self.assertIn("2026:03:04 05:06:07", text)
        self.assertIn("FakeMake FakeModel 9", text)
        self.assertIn("Treat as a lead and preserve the original file.", text)


@NEED
class UploadEndpoint(FivetTestCase):
    def token(self):
        return main.make_token("alice", "user", "Alice Tester")

    def post(self, data, name="secret_family_photo.jpg", token="__good__", case="T-100"):
        form = {"case_no": case}
        if token == "__good__":
            form["token"] = self.token()
        elif token is not None:
            form["token"] = token
        if data is not None:
            form["file"] = (io.BytesIO(data), name)
        return self.client.post("/api/photo/exif", data=form, content_type="multipart/form-data")

    def test_login_is_required(self):
        for tok in (None, "garbage", "a.b"):
            self.assertEqual(401, self.post(build_jpeg(), token=tok).status_code)
        self.assertEqual([], self.audit)

    def test_good_photo_is_read_and_audited_without_the_file_or_its_name(self):
        r = self.post(build_jpeg(gps=real_position()))
        self.assertEqual(200, r.status_code)
        body = r.get_json()
        self.assertEqual("live", body["status"])
        self.assertIn("35.083333, -106.650000", body["result"])
        self.assertIn("not stored on the server", body["result"])
        self.assertEqual(["PHOTO_UPLOAD"], self.actions())
        text = self.audit_text()
        self.assertNotIn("secret_family_photo", text)
        self.assertNotIn("35.083333", text)
        self.assertIn("file and file name not stored", text)

    def test_blanked_photo_shows_the_message_and_no_map(self):
        g = real_position()
        g.update(lat=[(0, 1), (0, 1), (0, 1)], lon=[(0, 1), (0, 1), (0, 1)])
        body = self.post(build_jpeg(gps=g)).get_json()
        self.assertIn(BLANKED, body["result"])
        self.assertNotIn("maps?q=", body["result"])

    def test_image_without_exif_is_read_as_no_exif(self):
        for data in (build_plain_jpeg(), build_png()):
            body = self.post(data, name="x.png").get_json()
            self.assertEqual("live", body["status"])
            self.assertIn("No EXIF metadata found", body["result"])

    def test_not_an_image_is_rejected_by_content_not_name(self):
        r = self.post(b"This is plain text, not a picture.", name="holiday.jpg")
        self.assertEqual(415, r.status_code)
        self.assertIn("not a recognized image", r.get_json()["error"])
        r = self.post(b"%PDF-1.4 fake pdf", name="scan.png")
        self.assertEqual(415, r.status_code)
        self.assertEqual([], self.audit)

    def test_an_image_with_the_wrong_extension_is_accepted(self):
        self.assertEqual(200, self.post(build_jpeg(), name="photo.txt").status_code)

    def test_empty_and_missing_files(self):
        self.assertEqual(400, self.post(b"").status_code)
        self.assertEqual(400, self.post(None).status_code)

    def test_over_ten_megabytes_is_rejected(self):
        self.assertEqual(10 * 1024 * 1024, main.UPLOAD_MAX_BYTES)
        big = build_jpeg() + b"\x00" * (main.UPLOAD_MAX_BYTES + 10)
        r = self.post(big)
        self.assertEqual(413, r.status_code)
        self.assertIn("10 MB", r.get_json()["error"])
        self.assertEqual([], self.audit)

    def test_content_sniffing(self):
        self.assertEqual("JPEG", main.sniff_image_kind(b"\xff\xd8\xff\xe0" + b"\x00" * 12))
        self.assertEqual("PNG", main.sniff_image_kind(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8))
        self.assertEqual("HEIC", main.sniff_image_kind(b"\x00\x00\x00\x18ftypheic" + b"\x00" * 4))
        self.assertEqual("WEBP", main.sniff_image_kind(b"RIFF\x00\x00\x00\x00WEBP" + b"\x00" * 4))
        self.assertIsNone(main.sniff_image_kind(b"MZ\x90\x00 an exe"))
        # a start that only looks like an image is not one
        self.assertIsNone(main.sniff_image_kind(b"\x89PNG" + b"\x00" * 12))                    # PNG needs the whole signature
        self.assertIsNone(main.sniff_image_kind(b"RIFF\x00\x00\x00\x00WAVE" + b"\x00" * 4))     # a RIFF that is not WEBP
        self.assertIsNone(main.sniff_image_kind(b"\x00\x00\x00\x18ftypisom" + b"\x00" * 4))     # an MP4 video
        self.assertIsNone(main.sniff_image_kind(b"\x00\x00\x00\x18XXXXheic" + b"\x00" * 4))     # the brand without ftyp
        self.assertIsNone(main.sniff_image_kind(b""))


@NEED
class ImageUrlPath(FivetTestCase):
    """The URL path must give the same EXIF text and the same blanked-location rule as an upload."""

    def run_url(self, data):
        with mock.patch.object(main, "fetch_public_bytes", return_value=data) as fetch:
            text = main.module_photo_forensics("https://example.test/photo.jpg", "job_url")
        fetch.assert_called_once()
        return text

    def test_blanked_location_on_the_url_path(self):
        g = real_position()
        g.update(lat=[(0, 1), (0, 1), (0, 1)], lon=[(0, 1), (0, 1), (0, 1)])
        text = self.run_url(build_jpeg(gps=g))
        self.assertIn(BLANKED, text)
        self.assertNotIn("maps?q=0.000000", text)

    def test_real_position_on_the_url_path_matches_the_upload_text(self):
        data = build_jpeg(gps=real_position())
        text = self.run_url(data)
        _, lines = main.exif_report_lines(data, allow_exiftool=False)
        for line in lines:
            if line.strip():
                self.assertIn(line, text)

    def test_both_paths_use_one_reader(self):
        import inspect
        self.assertIn("exif_report_lines(", inspect.getsource(main.module_photo_forensics))
        self.assertIn("exif_report_lines(", inspect.getsource(main.photo_exif))


if __name__ == "__main__":
    unittest.main()
