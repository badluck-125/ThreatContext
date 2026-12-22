#!/bin/bash
SAMPLE_FILE="./windows_sample-short.json"
METADATA_SAMPLE_FILE="./windows_sample-metadata.json"
TEMP_OUTPUT_FILE="./input_windows-sample_temp.json"


#    id                SERIAL PRIMARY KEY,
#    platform          TEXT  NOT NULL,       -- platform name (string per XML)
#    title             TEXT  NOT NULL,
#    point_of_interest JSONB,                -- JSON column per XML
#    sample_content    TEXT  NOT NULL,       -- raw log sample (largestring)
#    sample_source     TEXT NOT NULL DEFAULT 'unprovided',
#    date_added        DATE  NOT NULL DEFAULT CURRENT_DATE,
#    date_modified    DATE  NOT NULL DEFAULT CURRENT_DATE

#API_ENDPOINT_SAMPLE="http://127.0.0.1:8090/index.php/sample-entry"
API_ENDPOINT_SAMPLE="http://127.0.0.1:8090"

while read -r line;
do

    echo $line > $TEMP_OUTPUT_FILE
    jq -n --arg arg_cve_id $cve_id --arg arg_platform $PLATFORM --arg arg_ioc_id $ioc_id --arg arg_platform $platform --arg arg_source $METADATA_SOURCE '{"platform": $arg_exploit_id, "ioc_id": $arg_ioc_id,"platform": $arg_platform,"cve_source": $arg_source}' > $TEMP_OUTPUT_FILE
    curl -X POST $API_ENDPOINT_SAMPLE -H 'Content-Type: application/json' --data @$TEMP_OUTPUT_FILE

done < $SAMPLE_FILE

exit 0
