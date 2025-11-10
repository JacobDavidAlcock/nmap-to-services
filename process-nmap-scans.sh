#!/bin/bash
# process-nmap-scans.sh - Process a folder of nmap scan files and organize IPs by service
# Usage: ./process-nmap-scans.sh [nmap_files_directory] [output_directory]

set -e

# Default values
NMAP_DIR="${1:-.}"
OUTPUT_DIR="${2:-services}"
TEMP_DIR=$(mktemp -d)

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${BLUE}====================================================${NC}"
echo -e "${BLUE}  Nmap to Services - IP Organization Tool${NC}"
echo -e "${BLUE}====================================================${NC}"
echo

# Validate nmap directory
if [ ! -d "$NMAP_DIR" ]; then
    echo -e "${YELLOW}Error: Directory '$NMAP_DIR' not found${NC}"
    exit 1
fi

# Find all nmap files
NMAP_FILES=$(find "$NMAP_DIR" -type f -name "*nmap*.txt" 2>/dev/null)

if [ -z "$NMAP_FILES" ]; then
    echo -e "${YELLOW}Error: No nmap files found in '$NMAP_DIR'${NC}"
    echo "Looking for files matching pattern: *nmap*.txt"
    exit 1
fi

FILE_COUNT=$(echo "$NMAP_FILES" | wc -l)
echo -e "${GREEN}Found $FILE_COUNT nmap scan file(s)${NC}"
echo

# Create output directory
mkdir -p "$OUTPUT_DIR"
echo -e "${BLUE}Output directory: $OUTPUT_DIR${NC}"
echo

# Process each nmap file
echo -e "${BLUE}Processing nmap files...${NC}"
file_index=0
for file in $NMAP_FILES; do
    echo "  - $(basename "$file")"
    file_temp_dir="$TEMP_DIR/file_$file_index"
    mkdir -p "$file_temp_dir"
    awk -v output_dir="$file_temp_dir" -f "$(dirname "$0")/parse-nmap.awk" "$file" 2>/dev/null
    file_index=$((file_index + 1))
done

echo
echo -e "${BLUE}Consolidating results and removing duplicates...${NC}"

# Merge all temporary files and remove duplicates
for temp_subdir in "$TEMP_DIR"/file_*; do
    if [ -d "$temp_subdir" ]; then
        for temp_file in "$temp_subdir"/*.txt; do
            if [ -f "$temp_file" ]; then
                filename=$(basename "$temp_file")
                output_file="$OUTPUT_DIR/$filename"

                # If output file exists, append and deduplicate
                if [ -f "$output_file" ]; then
                    cat "$temp_file" >> "$output_file"
                    sort -u -t . -k 1,1n -k 2,2n -k 3,3n -k 4,4n "$output_file" -o "$output_file"
                else
                    # Create new file with sorted, unique IPs
                    sort -u -t . -k 1,1n -k 2,2n -k 3,3n -k 4,4n "$temp_file" > "$output_file"
                fi
            fi
        done
    fi
done

# Clean up temp directory
rm -rf "$TEMP_DIR"

# Display summary
echo
echo -e "${GREEN}====================================================${NC}"
echo -e "${GREEN}  Processing Complete!${NC}"
echo -e "${GREEN}====================================================${NC}"
echo

# Count and display results
SERVICE_COUNT=$(find "$OUTPUT_DIR" -type f -name "*.txt" | wc -l)
echo -e "${GREEN}Created $SERVICE_COUNT service/category files${NC}"
echo

echo -e "${BLUE}Summary of discovered services:${NC}"
for file in "$OUTPUT_DIR"/*.txt; do
    if [ -f "$file" ]; then
        count=$(wc -l < "$file")
        filename=$(basename "$file" .txt)
        printf "  %-30s %5d hosts\n" "$filename:" "$count"
    fi
done

echo
echo -e "${BLUE}Files are located in: ${GREEN}$OUTPUT_DIR/${NC}"
echo
