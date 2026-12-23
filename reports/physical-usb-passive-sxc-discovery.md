# P1000 v1.8: passive USB SXC discovery (2026-12-23)

## Scope and physical observations

One physical COOLPIX P1000, previously confirmed by its owner to run firmware 1.8, was connected over USB on Windows. The check used ordinary Windows Portable Devices (WPD)/Shell hierarchy enumeration; it did not send custom PTP operations.

| Local time (Warsaw, CET) | Read-only check | Observed result |
| --- | --- | --- |
| 10:52:10.761 | Windows PnP presence/status | P1000, WPD, OK |
| 10:52:56.889–10:52:57.045 | Ordinary device root enumeration | one removable storage |
| 10:53:06.246–10:53:06.410 | Ordinary removable-storage root enumeration | two entries; zero exact SXC discovery/request/response filename matches |
| 10:53:57.836 | Windows PnP presence/status after enumeration | P1000, WPD, OK |

The check was confined to the ordinary visible hierarchy. It did not open media files, recursively inspect unrelated content, target special object handles, change properties, upload files, or invoke SXC/vendor commands. Processes terminated normally. No persistent tool session was left open.

WPD returned successful enumeration results, not raw PTP response codes. No previously verified raw PTP wrapper could be located in the scoped local search; direct GetDeviceInfo/GetStorageIDs response codes and explicit PTP session open/close were not independently captured in this run.

## Independent offline review

Stock firmware 1.8 contains SXC logical discovery and response objects. The existing diagnostic handler recognizes these names, but their existence in firmware does not establish that they are exposed to an ordinary PTP session before a host-initiated transaction.

The discovery metadata branch returns a fixed name and zero size. The response metadata branch, depending on state, can invoke internal state handling. The response payload is associated with a shared RAM buffer. This is not a demonstrated read-only external backup interface.

CamVersion2 and CamDiagCameraInfo are classified as internal SXC GET requests, not ordinary advertised PTP properties. Previous offline analysis indicates that initiating the SXC transaction requires host object transfer. Even if the intended XML action is a GET, the complete external transaction is not passive, and its effects on physical camera state have not been verified. The strict no-upload/no-write boundary was therefore respected: no such request was sent.

## Conclusion

The physical camera was accessible and remained connected normally. No SXC discovery object was observed in the ordinary enumerated root; this is a limited negative finding, not proof of absence across all internal modes. The SXC channel was not opened, and neither a version/diagnostic response nor calibration data was obtained. No basis was established to pursue SXC calibration reads under the stipulated passive-only rules.
