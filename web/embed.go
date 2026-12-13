package web

import _ "embed"

//go:embed dashboard.html
var DashboardHTML []byte

//go:embed favicon.svg
var FaviconSVG []byte
