module example.invalid/synthetic-app

go 1.22

require example.invalid/synthetic-single v1.2.3

require (
	example.invalid/synthetic-block v0.5.0
	example.invalid/synthetic-indirect v2.1.0 // indirect
)

replace example.invalid/synthetic-single => ../local
