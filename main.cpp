#include<iostream>
#include<windows.h>
#include<fstream>
#include<cstring>
#include<string>
#include<vector> 
#include<limits>

// [User Input Path] ➔ [CleanPath()] ➔ [ReadFileToBuffer()] ➔ [ValidatePEHeaders()] ➔ [PrintPEFields()]

// 1. Remove quotes that appear when files are dragged and dropped directly
std::string CleanFilePath(std::string path){
    if(!path.empty() && path.front() == '"'){
        path.erase(0,1); // Strip opening quote
    } 
    if(!path.empty() && path.back() == '"') {
        path.pop_back(); // Strip closing quote
    }
    return path;
}

// 2. "Safely" read a physical file into a dynamically managed byte buffer vector
std::vector<char> RFTB(const std::string& path){
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if(!file.is_open()){
        throw std::runtime_error("Failed to open file. Verify the path is valid.");
    }

    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg); // Reset pointer loop back to base zero

    // Enforce basic structural footprint constraints early
    if(size < sizeof(IMAGE_DOS_HEADER)){
        file.close();
        throw std::runtime_error("File payload footprint is too small to contain a PE header layout.");
    }

    // Allocate buffer storage array matching the explicit file length
    std::vector<char> buffer(size);

    if (!file.read(buffer.data(), size)) {
        file.close();
        throw std::runtime_error("Critical data capture failure reading file stream bytes into memory.");
    }
        
    file.close();
    return buffer;
}

// 3. Re-usable structural headers validation function
PIMAGE_NT_HEADERS ValidatePE(char* fileBase, size_t fileSize){
    // Cast base pointer safely to inspect the initial DOS layout structure
    PIMAGE_DOS_HEADER dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(fileBase);
    
    // Look for iconic DOS 'MZ' header signature bytes
    if(dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        throw std::runtime_error("Invalid DOS layout format signature. Missing legacy 'MZ' bytes.");
    }

    // Dynamic boundary check: verify if the calculated offset exists safely inside the file map
    if(dosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) > fileSize) {
        throw std::runtime_error("Corrupted structure payload metadata: NT index offset extends beyond real buffer space boundaries.");
    }

    // Advance pointer array forward by e_lfanew offset to inspect Windows core NT headers block
    PIMAGE_NT_HEADERS ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(fileBase + dosHeader->e_lfanew);
    
    if(ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        throw std::runtime_error("Invalid NT target platform file signature pattern. Missing 'PE' validation blocks.");
    }
    return ntHeaders; // Return validated structure pointers directly
}

// MAJOR Step : 4. COFF FILE HEADER METADATA ANALYSIS FUNCTION
void PrintFileHeader(const IMAGE_FILE_HEADER& fileHeader) {
    std::cout << "\n=== COFF FILE HEADER METADATA ==\n";

    // Interpret targeted hardware platforms mapping configuration properties
    std::cout << "Target Hardware Machine Architecture : 0x" << std::hex << fileHeader.Machine;
    if(fileHeader.Machine == IMAGE_FILE_MACHINE_AMD64) std::cout << " (x64 / 64-Bit Profile)\n";
    else if(fileHeader.Machine == IMAGE_FILE_MACHINE_I386) std::cout << " (x86 / 32-Bit Profile)\n";
    else std::cout << " (Alternative/ARM Core Module Architecture Target Layout)\n";

    std::cout << "Registered Total Sub-Sections Array : " << std::dec << fileHeader.NumberOfSections << "\n";
    std::cout << "Internal Compiling Unix Epoch Stamp : 0x" << std::hex << fileHeader.TimeDateStamp << "\n";

    // Interpret characteristics flag arrays via logical bitmasks
    std::cout << "Characteristics Attribute Flags      : 0x" << fileHeader.Characteristics << " ";
    if (fileHeader.Characteristics & IMAGE_FILE_DLL) {
        std::cout << "(Dynamic Link Shared Library System File Module / .dll)\n";
    } else if (fileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) {
        std::cout << "(Stand-alone Application Program Execution Environment / .exe)\n";
    } else {
        std::cout << "(Specialized Package Object Core Layout Module Configuration)\n";
    }
}

// Improved version of RiskAnalyzer passing the headers and section vectors
void RiskAnalyzer(
    const IMAGE_FILE_HEADER& fileHeader,
    const IMAGE_OPTIONAL_HEADER& optHeader,
    const std::vector<IMAGE_SECTION_HEADER>& sections)
{
    int riskScore = 0;
    std::vector<std::string> triggers;

    // Rule 1: COFF Checks
    if (fileHeader.NumberOfSections < 3 || fileHeader.NumberOfSections > 8) {
        riskScore += 10;
        triggers.push_back("[?] Anomalous section count (Possible packing or obfuscation)");
    }
    if (!(fileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) && !(fileHeader.Characteristics & IMAGE_FILE_DLL)){
        riskScore += 20;
        triggers.push_back("[?] Missing standard executable/dll characteristics");
    }

    // Rule 2: Optional Header Exploit Mitigation Checks
    // Check for ASLR (Address Space Layout Randomization)
    if(!(optHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)) {
        riskScore += 15;
        triggers.push_back("[!] Security Risk: ASLR Mitigation is disabled");
    }

    // Check for DEP/NX (Data Execution Prevention) - Fixed precedence operator (!)
    if(!(optHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)){
        riskScore += 15;
        triggers.push_back("[!] Security Risk: DEP/NX mitigation is disabled");
    }

    // Rule 3: Section Header Deep Analysis Rules
    for(const auto& section : sections) {
        std::string secName(reinterpret_cast<const char*>(section.Name), 8);
        secName = secName.c_str(); // Clean trailing nulls

        // Rule A: Check for writable + Executable sections 
        DWORD writeAndExec = IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;
        if((section.Characteristics & writeAndExec) == writeAndExec) {
            riskScore += 40;
            triggers.push_back("[!!] CRITICAL : section '" + secName + "' is both WRITABLE and EXECUTABLE (Shellcode behavior)");
        }

        // Rule B: Check for extreme Section size mismatch - Fixed multiline formatting typo
        if(section.SizeOfRawData == 0 && section.Misc.VirtualSize > 0x1000) {
            riskScore += 25;
            triggers.push_back("[?] Suspicious uninitialized memory Allocation in section '" + secName + "' (Packed Signature)");
        }

        // Rule C: Well known packer signatures
        if(secName.find("UPX") != std::string::npos){
            riskScore += 30;
            triggers.push_back("[~] Known Packer Signature Detected: UPX");
        }
    }

    // Summary capping score - Fixed typo variable spelling
    if(riskScore > 100) riskScore = 100; 

    std::cout << "\n===========RISK ANALYSIS==========\n";
    std::cout << " Analysis Results: " << std::endl;
    std::cout << "         Total risk Score : " << std::dec << riskScore << " / 100\n";
    std::cout << "          Risk Category: ";
    if(riskScore >= 60) std::cout << " [<!>] HIGH RISK\n";
    else if(riskScore >= 20) std::cout << " [<!>] MEDIUM RISK\n";
    else std::cout << " [<+>] LOW RISK\n";

    if(!triggers.empty()){
        std::cout << "\nTriggered Indicators:\n";
        for (const auto& trigger : triggers){
            std::cout << " -> " << trigger << "\n";
        }
    }

    std::cout << "======================================\n";
} 

int main() {
    std::cout << "=======================================\n";
    std::cout << "    Portable Executable Analyzer       \n";
    std::cout << "========================================\n";

    std::cout << "Enter target file path (or drag and drop it here):\n--> ";

    std::string inputPath;
    std::getline(std::cin, inputPath);
    inputPath = CleanFilePath(inputPath);

    IMAGE_FILE_HEADER savedHeader; 
    IMAGE_OPTIONAL_HEADER savedOptHeader;
    std::vector<IMAGE_SECTION_HEADER> savedSections;
    bool validationPassed = false;

    try {
        // Read file into memory safely using function
        std::vector<char> fileMemBuf = RFTB(inputPath);
        char* fileBasePointer = fileMemBuf.data();
        size_t totalFileBytes = fileMemBuf.size();

        // Run validation layout procedures
        PIMAGE_NT_HEADERS validateHeaders = ValidatePE(fileBasePointer, totalFileBytes);

        std::cout << "\n[+] Validation Succeeded! Processing File Blueprint Layout...\n";
        std::cout << "---------------------------------------------------------------------\n";

        // Call individual extraction routines
        PrintFileHeader(validateHeaders->FileHeader);

        // Save structures before buffer falls out of scope
        savedHeader = validateHeaders->FileHeader;
        savedOptHeader = validateHeaders->OptionalHeader;

        // Extract section headers arrays sequentially following NT layouts
        PIMAGE_SECTION_HEADER firstSection = IMAGE_FIRST_SECTION(validateHeaders);
        for (int i = 0; i < savedHeader.NumberOfSections; ++i) {
            savedSections.push_back(firstSection[i]);
        }

        validationPassed = true;
    }
    catch (const std::exception& ex) {
        std::cerr << "\n[-] Error Encountered: " << ex.what() << "\n";
        return 1;
    }

    if(!validationPassed) return 1;

    std::cout << " Want to Analyze the risk? Y/N : " << std::endl;
    std::string answer;
    std::cin >> answer; 
    // Clear buffer safely
    std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n'); 

    if(answer == "Y" || answer == "y") {
        std::cout << " Analyzing Risk...." << std::endl;
        // Call updated analyzer tracking both optional configurations and subsections
        RiskAnalyzer(savedHeader, savedOptHeader, savedSections);
    } else {
    std::cout << " NOT processing with risk analysis..." << std::endl;
    std::cout << " Exiting... " << std::endl;
    return 0;
    }
    
    std::cout << "\nPress Enter to exit...";
    
    std::cin.get();
    
    return 0;

}