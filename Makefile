CXX = g++
CXXFLAGS = -std=c++17 -Wall -O2

siem: main.cpp
	$(CXX) $(CXXFLAGS) -o siem main.cpp

clean:
	rm -f siem siem.exe blocklist.txt incident_report.txt
