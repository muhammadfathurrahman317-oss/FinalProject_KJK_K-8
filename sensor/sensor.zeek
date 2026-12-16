# Network Flow Watch - Kelompok 8
# Network & Sensor Engineer: Mahrinza

# JSON logging
redef LogAscii::use_json = T;

# Disable automatic private IP classification
redef Site::private_address_space_is_local = F;

# Internal network zones
redef Site::local_nets = {
    10.20.0.0/24,
    10.30.0.0/24,
    10.40.0.0/24,
    10.50.0.0/24
};
