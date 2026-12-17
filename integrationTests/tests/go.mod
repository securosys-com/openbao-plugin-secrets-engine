module securosys.ch/integration/tests

replace securosys.ch/integration/client => ./../client
replace securosys.ch/test-helpers => ./../../testHelpers

replace securosys.ch/backend => ./../../backend

replace securosys.ch/helpers => ./../../helpers

go 1.27

require (
	securosys.ch/backend v0.0.0-00010101000000-000000000000
	securosys.ch/helpers v0.0.0-00010101000000-000000000000
	securosys.ch/integration/client v0.0.0-00010101000000-000000000000
	securosys.ch/test-helpers v0.0.0-00010101000000-000000000000
)
